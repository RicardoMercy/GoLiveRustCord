//! Non-locking tailer & parser tailored specifically to RustCord 0.4.60 log formats
//! (`apps/rustcord/src/{golive,voice_call,app,diagnostics}.rs`, `crates/voice/src/{transport,health,stream}.rs`).

use crate::logger::redact_secrets;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

const MAX_RECENT_RAW_LINES: usize = 80;
const INITIAL_TAIL_BYTES: u64 = 49_152;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum WatchPhase {
    Idle,
    Requesting,
    Connecting,
    WaitingForPeer,
    Connected,
    Flowing,
    StuckZeroKbps,
}

#[derive(Clone, Debug)]
pub struct RustCordTelemetry {
    pub log_path: Option<PathBuf>,
    pub log_exists: bool,
    pub detected_version: Option<String>,
    pub gateway_connected: bool,
    pub last_gateway_disconnect_reason: Option<String>,
    pub voice_server: Option<String>,
    pub voice_connected: bool,
    pub voice_timed_out: bool,
    pub voice_disconnect_count: u32,
    pub voice_disconnect_times: VecDeque<Instant>,
    pub last_voice_disconnect_reason: Option<String>,
    pub last_voice_disconnect_at: Option<Instant>,
    pub last_udp_ping_ms: Option<u32>,
    pub max_udp_ping_ms: Option<u32>,
    pub last_udp_ping_at: Option<Instant>,
    pub voice_packets_rx: u32,
    pub voice_packets_concealed: u32,
    pub voice_playback_gaps: u32,
    pub voice_worst_tick_delay_ms: u32,
    pub voice_loss_pct: u32,
    pub voice_health_at: Option<Instant>,
    pub watch_phase: WatchPhase,
    pub is_broadcasting: bool,
    pub waiting_for_peer: bool,
    pub last_stream_key: Option<String>,
    pub active_stream_id: Option<String>,
    pub last_codec: Option<String>,
    pub last_resolution: Option<String>,
    pub last_fps: u32,
    pub last_kbps: u32,
    pub last_dropped: u32,
    pub last_keyframe_requests: u32,
    pub prev_keyframe_requests: Option<u32>,
    pub keyframe_request_delta: u32,
    pub consecutive_pli_storm_ticks: u32,
    pub pli_storm_since: Option<Instant>,
    pub last_stream_drop_reason: Option<String>,
    pub last_stream_drop_at: Option<Instant>,
    pub peak_stream_kbps: u32,
    pub stream_started_live_at: Option<Instant>,
    pub watch_connected_at: Option<Instant>,
    pub waiting_for_peer_since: Option<Instant>,
    pub video_flowing_since: Option<Instant>,
    pub stuck_since: Option<Instant>,
    pub video_stalled_at: Option<Instant>,
    pub last_video_stall_detail: Option<String>,
    pub consecutive_zero_flow_stalls: u32,
    pub last_zero_flow_stall_at: Option<Instant>,
    pub last_event_summary: String,
    pub event_counter: u64,
    pub recent_raw_lines: VecDeque<String>,
}

impl Default for RustCordTelemetry {
    fn default() -> Self {
        Self {
            log_path: resolve_latest_rustcord_log_path(),
            log_exists: false,
            detected_version: None,
            gateway_connected: false,
            last_gateway_disconnect_reason: None,
            voice_server: None,
            voice_connected: false,
            voice_timed_out: false,
            voice_disconnect_count: 0,
            voice_disconnect_times: VecDeque::new(),
            last_voice_disconnect_reason: None,
            last_voice_disconnect_at: None,
            last_udp_ping_ms: None,
            max_udp_ping_ms: None,
            last_udp_ping_at: None,
            voice_packets_rx: 0,
            voice_packets_concealed: 0,
            voice_playback_gaps: 0,
            voice_worst_tick_delay_ms: 0,
            voice_loss_pct: 0,
            voice_health_at: None,
            watch_phase: WatchPhase::Idle,
            is_broadcasting: false,
            waiting_for_peer: false,
            last_stream_key: None,
            active_stream_id: None,
            last_codec: None,
            last_resolution: None,
            last_fps: 0,
            last_kbps: 0,
            last_dropped: 0,
            last_keyframe_requests: 0,
            prev_keyframe_requests: None,
            keyframe_request_delta: 0,
            consecutive_pli_storm_ticks: 0,
            pli_storm_since: None,
            last_stream_drop_reason: None,
            last_stream_drop_at: None,
            peak_stream_kbps: 0,
            stream_started_live_at: None,
            watch_connected_at: None,
            waiting_for_peer_since: None,
            video_flowing_since: None,
            stuck_since: None,
            video_stalled_at: None,
            last_video_stall_detail: None,
            consecutive_zero_flow_stalls: 0,
            last_zero_flow_stall_at: None,
            last_event_summary: "Aguardando eventos do RustCord…".to_string(),
            event_counter: 0,
            recent_raw_lines: VecDeque::with_capacity(MAX_RECENT_RAW_LINES),
        }
    }
}

/// Checks `%APPDATA%\RustCord\RustCord\config\rustcord.log`, `rustcord-2.log`
/// (RustCord 0.4.60 fallback in `diagnostics.rs:87`), and legacy `%APPDATA%\RustCord\config\rustcord.log`,
/// returning whichever existing file was modified most recently.
pub fn resolve_latest_rustcord_log_path() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok()?;
    let primary_dir = PathBuf::from(&appdata).join("RustCord").join("RustCord").join("config");
    let candidates = [
        primary_dir.join("rustcord.log"),
        primary_dir.join("rustcord-2.log"),
        PathBuf::from(&appdata).join("RustCord").join("config").join("rustcord.log"),
    ];
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for path in candidates {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.is_file() {
                let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                if best.as_ref().map(|(t, _)| mtime > *t).unwrap_or(true) {
                    best = Some((mtime, path));
                }
            }
        }
    }
    best.map(|(_, p)| p).or_else(|| Some(primary_dir.join("rustcord.log")))
}

fn open_shared_read(path: &PathBuf) -> Option<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE (0x7)
        // Guarantees RustCord 0.4.60 can ALWAYS rename rustcord.log -> rustcord-previous.log!
        opts.share_mode(0x7);
    }
    opts.open(path).ok()
}

pub struct RustCordLogTailer {
    offset: u64,
    partial: String,
    current_path: Option<PathBuf>,
    last_path_check: Instant,
    pub telemetry: RustCordTelemetry,
    initialized: bool,
}

impl RustCordLogTailer {
    pub fn new() -> Self {
        let initial_path = resolve_latest_rustcord_log_path();
        Self {
            offset: 0,
            partial: String::new(),
            current_path: initial_path,
            last_path_check: Instant::now(),
            telemetry: RustCordTelemetry::default(),
            initialized: false,
        }
    }

    pub fn poll(&mut self) -> (Vec<ParsedLogEvent>, bool) {
        let mut events = Vec::new();
        let mut was_initialized = self.initialized;

        if !self.initialized || self.last_path_check.elapsed().as_secs() >= 5 {
            self.last_path_check = Instant::now();
            if let Some(latest) = resolve_latest_rustcord_log_path() {
                if self.current_path.as_ref() != Some(&latest) {
                    self.current_path = Some(latest.clone());
                    self.offset = 0;
                    self.partial.clear();
                    self.reset_session_state();
                    self.initialized = false;
                    was_initialized = false;
                }
            }
        }

        let Some(path) = self.current_path.clone() else {
            self.telemetry.log_exists = false;
            return (events, !was_initialized);
        };
        self.telemetry.log_path = Some(path.clone());

        let Ok(meta) = fs::metadata(&path) else {
            self.telemetry.log_exists = false;
            return (events, !was_initialized);
        };
        self.telemetry.log_exists = true;
        let len = meta.len();

        // Log truncated/recreated (RustCord restarted)
        if len < self.offset {
            self.offset = 0;
            self.partial.clear();
            self.reset_session_state();
        }

        let mut skip_partial_first_line = false;
        if !self.initialized {
            self.initialized = true;
            if len > INITIAL_TAIL_BYTES {
                self.offset = len - INITIAL_TAIL_BYTES;
                skip_partial_first_line = true;
            }
        }

        if len == self.offset {
            return (events, !was_initialized);
        }

        let Some(mut file) = open_shared_read(&path) else {
            return (events, !was_initialized);
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return (events, !was_initialized);
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return (events, !was_initialized);
        }
        drop(file); // Release handle immediately

        self.offset += buf.len() as u64;
        let chunk = String::from_utf8_lossy(&buf);
        self.partial.push_str(&chunk);
        if skip_partial_first_line
            && let Some(pos) = self.partial.find('\n')
        {
            self.partial.drain(..=pos);
        }

        let now = Instant::now();
        while let Some(pos) = self.partial.find('\n') {
            let line = self.partial[..pos].trim_end_matches('\r').to_string();
            self.partial.drain(..=pos);
            if is_relevant_raw_line(&line) {
                if self.telemetry.recent_raw_lines.len() >= MAX_RECENT_RAW_LINES {
                    self.telemetry.recent_raw_lines.pop_front();
                }
                self.telemetry.recent_raw_lines.push_back(redact_secrets(&line));
            }
            if let Some(ev) = parse_rustcord_log_line(&line) {
                self.apply_event(&ev, now);
                events.push(ev);
            }
        }
        // Never let an old stream from the initial log backfill trigger zero-click auto-activate!
        if !was_initialized {
            self.telemetry.stream_started_live_at = None;
        }
        (events, !was_initialized)
    }

    pub fn reset_stream_timers(&mut self) {
        self.telemetry.watch_connected_at = if matches!(self.telemetry.watch_phase, WatchPhase::Connected) {
            Some(Instant::now())
        } else {
            None
        };
        self.telemetry.waiting_for_peer_since = None;
        self.telemetry.video_flowing_since = None;
        self.telemetry.stuck_since = None;
        self.telemetry.video_stalled_at = None;
        self.telemetry.last_video_stall_detail = None;
        self.telemetry.last_keyframe_requests = 0;
        self.telemetry.prev_keyframe_requests = None;
        self.telemetry.keyframe_request_delta = 0;
        self.telemetry.consecutive_pli_storm_ticks = 0;
        self.telemetry.pli_storm_since = None;
        self.telemetry.last_stream_drop_reason = None;
        self.telemetry.last_stream_drop_at = None;
        self.telemetry.peak_stream_kbps = 0;
        self.telemetry.stream_started_live_at = None;
        self.telemetry.voice_timed_out = false;
        self.telemetry.voice_health_at = None;
        self.telemetry.voice_disconnect_times.clear();
        self.telemetry.last_udp_ping_ms = None;
        self.telemetry.last_udp_ping_at = None;
        if matches!(self.telemetry.watch_phase, WatchPhase::StuckZeroKbps) {
            self.telemetry.watch_phase = WatchPhase::Idle;
        }
    }

    fn reset_session_state(&mut self) {
        self.telemetry.gateway_connected = false;
        self.telemetry.voice_connected = false;
        self.telemetry.voice_timed_out = false;
        self.telemetry.voice_server = None;
        self.telemetry.voice_packets_rx = 0;
        self.telemetry.voice_packets_concealed = 0;
        self.telemetry.voice_playback_gaps = 0;
        self.telemetry.voice_worst_tick_delay_ms = 0;
        self.telemetry.voice_loss_pct = 0;
        self.telemetry.voice_health_at = None;
        self.telemetry.voice_disconnect_count = 0;
        self.telemetry.voice_disconnect_times.clear();
        self.telemetry.last_udp_ping_ms = None;
        self.telemetry.max_udp_ping_ms = None;
        self.telemetry.last_udp_ping_at = None;
        self.telemetry.watch_phase = WatchPhase::Idle;
        self.telemetry.is_broadcasting = false;
        self.telemetry.waiting_for_peer = false;
        self.telemetry.active_stream_id = None;
        self.telemetry.prev_keyframe_requests = None;
        self.telemetry.keyframe_request_delta = 0;
        self.telemetry.consecutive_pli_storm_ticks = 0;
        self.telemetry.pli_storm_since = None;
        self.telemetry.last_stream_drop_reason = None;
        self.telemetry.last_stream_drop_at = None;
        self.telemetry.peak_stream_kbps = 0;
        self.telemetry.stream_started_live_at = None;
        self.telemetry.watch_connected_at = None;
        self.telemetry.waiting_for_peer_since = None;
        self.telemetry.video_flowing_since = None;
        self.telemetry.stuck_since = None;
        self.telemetry.video_stalled_at = None;
        self.telemetry.consecutive_zero_flow_stalls = 0;
        self.telemetry.last_zero_flow_stall_at = None;
    }

    /// Clears the consecutive zero-flow stall streak after changing route, stepping down MTU,
    /// or starting a fresh tunnel session.
    pub fn clear_zero_flow_stall_streak(&mut self) {
        self.telemetry.consecutive_zero_flow_stalls = 0;
        self.telemetry.last_zero_flow_stall_at = None;
    }

    fn record_zero_flow_stall_if_applicable(&mut self, now: Instant) {
        if self.telemetry.peak_stream_kbps == 0
            && (self.telemetry.video_stalled_at.is_some()
                || self.telemetry.watch_phase == WatchPhase::StuckZeroKbps)
        {
            if self
                .telemetry
                .last_zero_flow_stall_at
                .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(90))
            {
                self.telemetry.consecutive_zero_flow_stalls =
                    self.telemetry.consecutive_zero_flow_stalls.saturating_add(1);
            } else {
                self.telemetry.consecutive_zero_flow_stalls = 1;
            }
            self.telemetry.last_zero_flow_stall_at = Some(now);
        }
    }

    fn record_voice_instability(&mut self, reason: String, now: Instant) {
        if self
            .telemetry
            .last_voice_disconnect_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < Duration::from_millis(500))
        {
            self.telemetry.last_voice_disconnect_reason = Some(reason);
            return;
        }
        self.telemetry.voice_disconnect_count =
            self.telemetry.voice_disconnect_count.saturating_add(1);
        self.telemetry.last_voice_disconnect_reason = Some(reason);
        self.telemetry.last_voice_disconnect_at = Some(now);
        self.telemetry.voice_disconnect_times.push_back(now);
        // Keep a rolling 60s window
        while let Some(&front) = self.telemetry.voice_disconnect_times.front() {
            if now.duration_since(front).as_secs() > 60 {
                self.telemetry.voice_disconnect_times.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn apply_event(&mut self, ev: &ParsedLogEvent, now: Instant) {
        self.telemetry.event_counter += 1;
        match ev {
            ParsedLogEvent::Starting { version } => {
                self.reset_session_state();
                self.telemetry.detected_version = Some(version.clone());
                self.telemetry.last_event_summary = format!("RustCord {version} iniciado");
            }
            ParsedLogEvent::GatewayConnected => {
                self.telemetry.gateway_connected = true;
                self.telemetry.last_event_summary = "Gateway conectado".to_string();
            }
            ParsedLogEvent::GatewayDisconnected { reason } => {
                self.telemetry.gateway_connected = false;
                self.telemetry.last_gateway_disconnect_reason = Some(reason.clone());
                self.telemetry.last_event_summary = "Gateway desconectado (reconectando…)".to_string();
            }
            ParsedLogEvent::GatewayFatal { reason } => {
                self.telemetry.gateway_connected = false;
                self.telemetry.last_gateway_disconnect_reason = Some(reason.clone());
                self.telemetry.last_event_summary = format!("Gateway fatal: {reason}");
            }
            ParsedLogEvent::VoiceJoining => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_timed_out = false;
                self.telemetry.last_event_summary = "Entrando na chamada de voz…".to_string();
            }
            ParsedLogEvent::VoiceServer(server) => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_server = Some(server.clone());
                self.telemetry.last_event_summary = format!("Servidor de voz: {server}");
            }
            ParsedLogEvent::VoiceConnecting(server) => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_server = Some(server.clone());
                self.telemetry.last_event_summary = format!("Conectando voz em {server}…");
            }
            ParsedLogEvent::VoiceConnected => {
                self.telemetry.voice_connected = true;
                self.telemetry.voice_timed_out = false;
                self.telemetry.last_event_summary = "Conectado na chamada de voz".to_string();
            }
            ParsedLogEvent::VoiceUdpPing { rtt_ms } => {
                self.telemetry.voice_connected = true;
                self.telemetry.last_udp_ping_ms = Some(*rtt_ms);
                self.telemetry.last_udp_ping_at = Some(now);
                self.telemetry.max_udp_ping_ms = Some(
                    self.telemetry
                        .max_udp_ping_ms
                        .map(|m| m.max(*rtt_ms))
                        .unwrap_or(*rtt_ms),
                );
            }
            ParsedLogEvent::VoiceHealth {
                packets_rx,
                concealed,
                playback_gaps,
                worst_tick_delay_ms,
            } => {
                if *packets_rx > 0 {
                    self.telemetry.voice_connected = true;
                }
                self.telemetry.voice_packets_rx = *packets_rx;
                self.telemetry.voice_packets_concealed = *concealed;
                self.telemetry.voice_playback_gaps = *playback_gaps;
                self.telemetry.voice_worst_tick_delay_ms = *worst_tick_delay_ms;
                self.telemetry.voice_loss_pct = if *packets_rx > 0 {
                    ((*concealed as u64 * 100) / (*packets_rx as u64)) as u32
                } else {
                    0
                };
                self.telemetry.voice_health_at = Some(now);
            }
            ParsedLogEvent::VoiceTimeout { reason } => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_timed_out = true;
                self.record_voice_instability(reason.clone(), now);
                self.telemetry.last_event_summary =
                    "RTC travado: o servidor de voz não respondeu!".to_string();
            }
            ParsedLogEvent::VoiceDisconnected { reason } => {
                self.telemetry.voice_connected = false;
                if !is_benign_voice_disconnect(reason) {
                    self.record_voice_instability(reason.clone(), now);
                }
                self.telemetry.last_event_summary = format!("Voz desconectou: {reason}");
            }
            ParsedLogEvent::VoiceRejoin { attempt, reason } => {
                self.telemetry.voice_connected = false;
                let lower = reason.to_ascii_lowercase();
                if lower.contains("não respondeu")
                    || lower.contains("nao respondeu")
                    || lower.contains("did not respond")
                    || lower.contains("timed out")
                    || lower.contains("heartbeat")
                    || (*attempt >= 2 && lower.contains("path lost"))
                {
                    self.telemetry.voice_timed_out = true;
                }
                self.record_voice_instability(reason.clone(), now);
                self.telemetry.last_event_summary = format!("Reconectando voz: {reason}");
            }
            ParsedLogEvent::VoiceGaveUp { attempts, reason } => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_timed_out = true;
                self.record_voice_instability(reason.clone(), now);
                self.telemetry.last_event_summary =
                    format!("Voz desistiu após {attempts} tentativas: {reason}");
            }
            ParsedLogEvent::VoiceLeft => {
                self.telemetry.voice_connected = false;
                self.telemetry.voice_timed_out = false;
                self.telemetry.voice_server = None;
                self.telemetry.voice_packets_rx = 0;
                self.telemetry.voice_packets_concealed = 0;
                self.telemetry.voice_playback_gaps = 0;
                self.telemetry.voice_worst_tick_delay_ms = 0;
                self.telemetry.voice_loss_pct = 0;
                self.telemetry.voice_health_at = None;
                self.telemetry.last_udp_ping_ms = None;
                self.telemetry.last_udp_ping_at = None;
                self.telemetry.watch_phase = WatchPhase::Idle;
                self.telemetry.is_broadcasting = false;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.watch_connected_at = None;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.video_flowing_since = None;
                self.telemetry.stuck_since = None;
                self.telemetry.video_stalled_at = None;
                self.telemetry.last_event_summary = "Saiu da chamada de voz".to_string();
            }
            ParsedLogEvent::WatchRequesting(key) => {
                self.telemetry.last_stream_key = Some(key.clone());
                self.telemetry.active_stream_id = None;
                self.telemetry.is_broadcasting = false;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.watch_phase = WatchPhase::Requesting;
                self.telemetry.watch_connected_at = None;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.video_flowing_since = None;
                self.telemetry.stuck_since = None;
                self.telemetry.video_stalled_at = None;
                self.telemetry.last_fps = 0;
                self.telemetry.last_kbps = 0;
                self.telemetry.last_dropped = 0;
                self.telemetry.last_keyframe_requests = 0;
                self.telemetry.prev_keyframe_requests = None;
                self.telemetry.keyframe_request_delta = 0;
                self.telemetry.consecutive_pli_storm_ticks = 0;
                self.telemetry.pli_storm_since = None;
                self.telemetry.peak_stream_kbps = 0;
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary = "Solicitando transmissão…".to_string();
            }
            ParsedLogEvent::WatchConnecting(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = false;
                self.telemetry.watch_phase = WatchPhase::Connecting;
                self.telemetry.prev_keyframe_requests = None;
                self.telemetry.keyframe_request_delta = 0;
                self.telemetry.consecutive_pli_storm_ticks = 0;
                self.telemetry.pli_storm_since = None;
                self.telemetry.peak_stream_kbps = 0;
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary = "Conectando na transmissão…".to_string();
            }
            ParsedLogEvent::WatchWaitingForPeer(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = false;
                self.telemetry.waiting_for_peer = true;
                self.telemetry.watch_phase = WatchPhase::WaitingForPeer;
                if self.telemetry.waiting_for_peer_since.is_none() {
                    self.telemetry.waiting_for_peer_since = Some(now);
                }
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary =
                    "Aguardando outro participante na stream…".to_string();
            }
            ParsedLogEvent::WatchConnected(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = false;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.watch_phase = WatchPhase::Connected;
                self.telemetry.watch_connected_at = Some(now);
                self.telemetry.stuck_since = None;
                self.telemetry.last_event_summary = "Stream conectada (aguardando vídeo)".to_string();
            }
            ParsedLogEvent::GoLiveRequesting(target) => {
                self.telemetry.last_stream_key = Some(target.clone());
                self.telemetry.active_stream_id = None;
                self.telemetry.is_broadcasting = true;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.watch_phase = WatchPhase::Requesting;
                self.telemetry.watch_connected_at = None;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.video_flowing_since = None;
                self.telemetry.stuck_since = None;
                self.telemetry.video_stalled_at = None;
                self.telemetry.last_fps = 0;
                self.telemetry.last_kbps = 0;
                self.telemetry.last_dropped = 0;
                self.telemetry.last_keyframe_requests = 0;
                self.telemetry.prev_keyframe_requests = None;
                self.telemetry.keyframe_request_delta = 0;
                self.telemetry.consecutive_pli_storm_ticks = 0;
                self.telemetry.pli_storm_since = None;
                self.telemetry.peak_stream_kbps = 0;
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary = "Iniciando sua Go Live…".to_string();
            }
            ParsedLogEvent::GoLiveConnecting(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = true;
                self.telemetry.watch_phase = WatchPhase::Connecting;
                self.telemetry.prev_keyframe_requests = None;
                self.telemetry.keyframe_request_delta = 0;
                self.telemetry.consecutive_pli_storm_ticks = 0;
                self.telemetry.pli_storm_since = None;
                self.telemetry.peak_stream_kbps = 0;
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary = "Conectando sua Go Live…".to_string();
            }
            ParsedLogEvent::GoLiveWaitingForPeer(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = true;
                self.telemetry.waiting_for_peer = true;
                self.telemetry.watch_phase = WatchPhase::WaitingForPeer;
                if self.telemetry.waiting_for_peer_since.is_none() {
                    self.telemetry.waiting_for_peer_since = Some(now);
                }
                self.telemetry.video_flowing_since = None;
                self.telemetry.stuck_since = None;
                self.telemetry.stream_started_live_at = Some(now);
                self.telemetry.last_event_summary =
                    "Sua Go Live pronta — aguardando 1º espectador…".to_string();
            }
            ParsedLogEvent::GoLiveLive(stream_id) => {
                if let Some(id) = stream_id {
                    self.telemetry.active_stream_id = Some(id.clone());
                }
                self.telemetry.is_broadcasting = true;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.watch_phase = WatchPhase::Connected;
                self.telemetry.watch_connected_at = Some(now);
                self.telemetry.stuck_since = None;
                self.telemetry.last_event_summary =
                    "Sua Go Live está no ar (estabilizando…)".to_string();
            }
            ParsedLogEvent::GoLiveRate { kbps } => {
                self.telemetry.is_broadcasting = true;
                self.telemetry.last_kbps = *kbps;
                if *kbps > 0 && !self.telemetry.waiting_for_peer {
                    self.telemetry.watch_phase = WatchPhase::Flowing;
                    self.telemetry.stuck_since = None;
                    self.telemetry.video_stalled_at = None;
                    self.telemetry.consecutive_zero_flow_stalls = 0;
                    self.telemetry.last_zero_flow_stall_at = None;
                    if self.telemetry.video_flowing_since.is_none() {
                        self.telemetry.video_flowing_since = Some(now);
                    }
                    self.telemetry.last_event_summary =
                        format!("Sua Go Live transmitindo: {kbps}kbps");
                }
            }
            ParsedLogEvent::GoLiveStats {
                codec,
                resolution,
                fps,
                kbps,
                dropped,
                keyframe_requests,
                waiting_for_peer,
            } => {
                let delta = match self.telemetry.prev_keyframe_requests {
                    Some(prev) if *keyframe_requests >= prev => keyframe_requests - prev,
                    Some(_) => *keyframe_requests,
                    // First sample in session/backfill: establish baseline without false PLI alarm.
                    None => 0,
                };
                self.telemetry.prev_keyframe_requests = Some(*keyframe_requests);
                self.telemetry.keyframe_request_delta = delta;

                self.telemetry.is_broadcasting = true;
                self.telemetry.waiting_for_peer = *waiting_for_peer;
                self.telemetry.last_dropped = *dropped;
                self.telemetry.last_keyframe_requests = *keyframe_requests;
                self.telemetry.last_codec = Some(codec.clone());
                self.telemetry.last_resolution = Some(resolution.clone());
                self.telemetry.last_fps = *fps;
                self.telemetry.last_kbps = *kbps;
                self.telemetry.peak_stream_kbps = self.telemetry.peak_stream_kbps.max(*kbps);

                if *waiting_for_peer {
                    self.telemetry.watch_phase = WatchPhase::WaitingForPeer;
                    if self.telemetry.waiting_for_peer_since.is_none() {
                        self.telemetry.waiting_for_peer_since = Some(now);
                    }
                    self.telemetry.video_flowing_since = None;
                    self.telemetry.stuck_since = None;
                    self.telemetry.consecutive_pli_storm_ticks = 0;
                    self.telemetry.pli_storm_since = None;
                    self.telemetry.last_event_summary =
                        "Sua Go Live pronta — aguardando 1º espectador…".to_string();
                } else if *kbps > 0 || *fps > 0 {
                    self.telemetry.waiting_for_peer_since = None;
                    self.telemetry.watch_phase = WatchPhase::Flowing;
                    self.telemetry.stuck_since = None;
                    self.telemetry.video_stalled_at = None;
                    self.telemetry.consecutive_zero_flow_stalls = 0;
                    self.telemetry.last_zero_flow_stall_at = None;
                    if self.telemetry.video_flowing_since.is_none() {
                        self.telemetry.video_flowing_since = Some(now);
                    }
                    let active_encoding = *fps >= 5;
                    let congestion_collapse =
                        active_encoding && self.telemetry.peak_stream_kbps >= 1500 && *kbps <= 800 && delta >= 4;
                    if (delta >= 7 && *fps >= 2) || congestion_collapse {
                        self.telemetry.consecutive_pli_storm_ticks =
                            self.telemetry.consecutive_pli_storm_ticks.saturating_add(1);
                        self.telemetry.pli_storm_since.get_or_insert(now);
                    } else if delta >= 4 && active_encoding {
                        self.telemetry.consecutive_pli_storm_ticks =
                            self.telemetry.consecutive_pli_storm_ticks.saturating_add(1);
                        if self.telemetry.consecutive_pli_storm_ticks >= 2 {
                            self.telemetry.pli_storm_since.get_or_insert(now);
                        }
                    } else if delta <= 1
                        && (*kbps >= 1200 || self.telemetry.peak_stream_kbps < 1500)
                    {
                        self.telemetry.consecutive_pli_storm_ticks = 0;
                        self.telemetry.pli_storm_since = None;
                    }
                    if self.telemetry.pli_storm_since.is_some() {
                        self.telemetry.last_event_summary = format!(
                            "Go Live congestionada (keyframes +{delta}/10s, {kbps}kbps)"
                        );
                    } else {
                        self.telemetry.last_event_summary =
                            format!("Sua Go Live fluindo: {codec} {resolution} {fps}fps {kbps}kbps");
                    }
                } else if *keyframe_requests >= 9
                    || (self.telemetry.peak_stream_kbps == 0 && {
                        if self.telemetry.watch_phase == WatchPhase::Connected
                            && self.telemetry.watch_connected_at.is_none()
                        {
                            self.telemetry.watch_connected_at = Some(now);
                        }
                        *keyframe_requests >= 3
                            && self.telemetry.watch_connected_at.is_some_and(|c| {
                                now.saturating_duration_since(c) >= Duration::from_secs(15)
                            })
                    })
                {
                    self.telemetry.watch_phase = WatchPhase::StuckZeroKbps;
                    if self.telemetry.stuck_since.is_none() {
                        self.telemetry.stuck_since = Some(now);
                    }
                    self.telemetry.last_event_summary = format!(
                        "Sua Go Live sem vídeo: {codec} {resolution} 0fps 0kbps ({keyframe_requests} keyframes pedidos)"
                    );
                }
            }
            ParsedLogEvent::WatchStats {
                codec,
                resolution,
                fps,
                kbps,
                dropped,
                keyframe_requests,
            } => {
                let delta = match self.telemetry.prev_keyframe_requests {
                    Some(prev) if *keyframe_requests >= prev => keyframe_requests - prev,
                    Some(_) => *keyframe_requests,
                    None => 0,
                };
                self.telemetry.prev_keyframe_requests = Some(*keyframe_requests);
                self.telemetry.keyframe_request_delta = delta;

                let prev_dropped = self.telemetry.last_dropped;
                let new_drops = *dropped > prev_dropped;
                self.telemetry.last_codec = Some(codec.clone());
                self.telemetry.last_resolution = Some(resolution.clone());
                self.telemetry.last_fps = *fps;
                self.telemetry.last_kbps = *kbps;
                self.telemetry.peak_stream_kbps = self.telemetry.peak_stream_kbps.max(*kbps);
                self.telemetry.last_dropped = *dropped;
                self.telemetry.last_keyframe_requests = *keyframe_requests;

                if *fps >= 1 && *kbps > 0 && resolution != "0x0" {
                    self.telemetry.watch_phase = WatchPhase::Flowing;
                    self.telemetry.stuck_since = None;
                    self.telemetry.video_stalled_at = None;
                    self.telemetry.consecutive_zero_flow_stalls = 0;
                    self.telemetry.last_zero_flow_stall_at = None;
                    if self.telemetry.video_flowing_since.is_none() {
                        self.telemetry.video_flowing_since = Some(now);
                    }
                    self.telemetry.last_event_summary =
                        format!("Stream OK: {codec} {resolution} {fps}fps {kbps}kbps");
                } else if *fps == 0
                    && ((self.telemetry.peak_stream_kbps == 0
                        && *kbps == 0
                        && (*keyframe_requests >= 6 || {
                            if self.telemetry.watch_phase == WatchPhase::Connected
                                && self.telemetry.watch_connected_at.is_none()
                            {
                                self.telemetry.watch_connected_at = Some(now);
                            }
                            *keyframe_requests >= 3
                                && self.telemetry.watch_connected_at.is_some_and(|c| {
                                    now.saturating_duration_since(c) >= Duration::from_secs(15)
                                })
                        }))
                        || (delta >= 4 && (new_drops || self.telemetry.video_stalled_at.is_some())))
                {
                    self.telemetry.watch_phase = WatchPhase::StuckZeroKbps;
                    if self.telemetry.stuck_since.is_none() {
                        self.telemetry.stuck_since = Some(now);
                    }
                    self.telemetry.last_event_summary = format!(
                        "Stream travada: {codec} {resolution} {fps}fps {kbps}kbps ({keyframe_requests} keyframes pedidos)"
                    );
                }
            }
            ParsedLogEvent::GoLiveReceiveHealth { complete, incomplete, lost, waited_keyframe } => {
                if *complete > 0 && *incomplete == 0 && *lost < 10 {
                    self.telemetry.video_stalled_at = None;
                } else if *lost >= 80
                    || (*incomplete >= 25 && *incomplete * 3 >= (*complete).max(1))
                {
                    if self.telemetry.video_stalled_at.is_none() {
                        self.telemetry.video_stalled_at = Some(now);
                    }
                    self.telemetry.last_video_stall_detail = Some(format!(
                        "{complete} completas, {incomplete} incompletas, {lost} perdidos, {waited_keyframe} esperando keyframe"
                    ));
                } else if *complete == 0 && (*incomplete > 0 || *lost > 0) {
                    self.telemetry.last_video_stall_detail = Some(format!(
                        "0 completas, {incomplete} incompletas, {lost} perdidos, {waited_keyframe} esperando keyframe"
                    ));
                }
            }
            ParsedLogEvent::GoLiveVideoStalled { detail } => {
                self.telemetry.last_video_stall_detail = Some(detail.clone());
                if !is_clean_network_video_stall(detail) {
                    if self.telemetry.video_stalled_at.is_none() {
                        self.telemetry.video_stalled_at = Some(now);
                    }
                    self.telemetry.last_event_summary =
                        "Vídeo da Go Live travado (sem quadros nos últimos 10s)".to_string();
                }
            }
            ParsedLogEvent::StreamEnded { stream_id, reason } => {
                let matches_id = self
                    .telemetry
                    .active_stream_id
                    .as_deref()
                    .is_some_and(|cur| cur.eq_ignore_ascii_case(stream_id));
                let matches_key = self
                    .telemetry
                    .last_stream_key
                    .as_deref()
                    .is_some_and(|cur| cur.eq_ignore_ascii_case(stream_id));
                let fallback_match = self.telemetry.active_stream_id.is_none()
                    && self.telemetry.watch_phase != WatchPhase::Idle
                    && self
                        .telemetry
                        .last_stream_key
                        .as_deref()
                        .is_none_or(|cur| !stream_id.contains(':') || cur.eq_ignore_ascii_case(stream_id));
                if matches_id || matches_key || fallback_match {
                    self.record_zero_flow_stall_if_applicable(now);
                    if let Some(r) = reason {
                        self.telemetry.last_stream_drop_reason = Some(r.clone());
                        self.telemetry.last_stream_drop_at = Some(now);
                        self.telemetry.last_event_summary =
                            format!("Transmissão caiu: {r}");
                    } else {
                        self.telemetry.last_event_summary = "Transmissão encerrada".to_string();
                    }
                    self.telemetry.watch_phase = WatchPhase::Idle;
                    self.telemetry.is_broadcasting = false;
                    self.telemetry.waiting_for_peer = false;
                    self.telemetry.active_stream_id = None;
                    self.telemetry.watch_connected_at = None;
                    self.telemetry.waiting_for_peer_since = None;
                    self.telemetry.video_flowing_since = None;
                    self.telemetry.stuck_since = None;
                    self.telemetry.video_stalled_at = None;
                    self.telemetry.last_fps = 0;
                    self.telemetry.last_kbps = 0;
                    self.telemetry.last_dropped = 0;
                    self.telemetry.last_keyframe_requests = 0;
                    self.telemetry.prev_keyframe_requests = None;
                    self.telemetry.keyframe_request_delta = 0;
                    self.telemetry.consecutive_pli_storm_ticks = 0;
                    self.telemetry.pli_storm_since = None;
                    self.telemetry.peak_stream_kbps = 0;
                    self.telemetry.stream_started_live_at = None;
                    self.telemetry.last_stream_key = None;
                }
            }
            ParsedLogEvent::WatchStopped => {
                self.record_zero_flow_stall_if_applicable(now);
                self.telemetry.watch_phase = WatchPhase::Idle;
                self.telemetry.is_broadcasting = false;
                self.telemetry.waiting_for_peer = false;
                self.telemetry.active_stream_id = None;
                self.telemetry.watch_connected_at = None;
                self.telemetry.waiting_for_peer_since = None;
                self.telemetry.video_flowing_since = None;
                self.telemetry.stuck_since = None;
                self.telemetry.video_stalled_at = None;
                self.telemetry.last_fps = 0;
                self.telemetry.last_kbps = 0;
                self.telemetry.last_dropped = 0;
                self.telemetry.last_keyframe_requests = 0;
                self.telemetry.prev_keyframe_requests = None;
                self.telemetry.keyframe_request_delta = 0;
                self.telemetry.consecutive_pli_storm_ticks = 0;
                self.telemetry.pli_storm_since = None;
                self.telemetry.peak_stream_kbps = 0;
                self.telemetry.stream_started_live_at = None;
                self.telemetry.last_stream_key = None;
                self.telemetry.last_event_summary = "Transmissão encerrada".to_string();
            }
        }
    }
}

fn is_relevant_raw_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if lower.contains("presence sent (") {
        return false;
    }
    lower.contains("rustcord::golive")
        || lower.contains("rustcord::voice_call")
        || lower.contains("rustcord::rtc_regions")
        || lower.contains("discord::voice")
        || lower.contains("voice::health")
        || lower.contains("go live")
        || lower.contains("watch:")
        || lower.contains("webrtc")
        || lower.contains("dtls")
        || lower.contains(" ice ")
        || lower.contains("stun")
        || lower.contains("turn")
        || lower.contains("gateway:")
        || lower.contains("gateway disconnected")
        || lower.contains("udp ping")
        || lower.contains("rustcord ")
        || lower.contains(" warn ")
        || lower.contains(" error ")
}

fn is_benign_voice_disconnect(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("disconnected this device from the call")
        || lower.contains("4014")
        || lower.contains("terminated (4022)")
        || lower == "none"
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedLogEvent {
    Starting { version: String },
    GatewayConnected,
    GatewayDisconnected { reason: String },
    GatewayFatal { reason: String },
    VoiceJoining,
    VoiceServer(String),
    VoiceConnecting(String),
    VoiceConnected,
    VoiceUdpPing { rtt_ms: u32 },
    VoiceHealth {
        packets_rx: u32,
        concealed: u32,
        playback_gaps: u32,
        worst_tick_delay_ms: u32,
    },
    VoiceTimeout { reason: String },
    VoiceDisconnected { reason: String },
    VoiceRejoin { attempt: u32, reason: String },
    VoiceGaveUp { attempts: u32, reason: String },
    VoiceLeft,
    WatchRequesting(String),
    WatchConnecting(Option<String>),
    WatchWaitingForPeer(Option<String>),
    WatchConnected(Option<String>),
    GoLiveRequesting(String),
    GoLiveConnecting(Option<String>),
    GoLiveWaitingForPeer(Option<String>),
    GoLiveLive(Option<String>),
    GoLiveRate { kbps: u32 },
    GoLiveStats {
        codec: String,
        resolution: String,
        fps: u32,
        kbps: u32,
        dropped: u32,
        keyframe_requests: u32,
        waiting_for_peer: bool,
    },
    WatchStats {
        codec: String,
        resolution: String,
        fps: u32,
        kbps: u32,
        dropped: u32,
        keyframe_requests: u32,
    },
    GoLiveReceiveHealth {
        complete: u32,
        incomplete: u32,
        lost: u32,
        waited_keyframe: u32,
    },
    GoLiveVideoStalled { detail: String },
    StreamEnded {
        stream_id: String,
        reason: Option<String>,
    },
    WatchStopped,
}

fn extract_paren_stream_id(line: &str) -> Option<String> {
    let pos = line.find("(stream ")?;
    let rest = &line[pos + "(stream ".len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

/// Faithful parser for RustCord 0.4.60 real log strings.
pub fn parse_rustcord_log_line(line: &str) -> Option<ParsedLogEvent> {
    if let Some(pos) = line.find("] RustCord ") {
        let rest = &line[pos + "] RustCord ".len()..];
        let version = rest.split_whitespace().next()?.to_string();
        if rest.contains("starting") {
            return Some(ParsedLogEvent::Starting { version });
        }
    }
    if line.contains("gateway: connected") {
        return Some(ParsedLogEvent::GatewayConnected);
    }
    if let Some(pos) = line.find("gateway: disconnected: ") {
        let reason = line[pos + "gateway: disconnected: ".len()..].trim().to_string();
        return Some(ParsedLogEvent::GatewayDisconnected { reason });
    }
    if let Some(pos) = line.find("gateway disconnected: ") {
        let reason = line[pos + "gateway disconnected: ".len()..].trim().to_string();
        return Some(ParsedLogEvent::GatewayDisconnected { reason });
    }
    if let Some(pos) = line.find("gateway: fatal: ") {
        let reason = line[pos + "gateway: fatal: ".len()..].trim().to_string();
        return Some(ParsedLogEvent::GatewayFatal { reason });
    }
    if line.contains("voice: joining channel") {
        return Some(ParsedLogEvent::VoiceJoining);
    }
    if let Some(pos) = line.find("voice: voice server ") {
        let rest = &line[pos + "voice: voice server ".len()..];
        if !rest.starts_with("update without") {
            let server = rest.split_whitespace().next()?.to_string();
            return Some(ParsedLogEvent::VoiceServer(server));
        }
    }
    if let Some(pos) = line.find("voice: connecting to ") {
        let rest = &line[pos + "voice: connecting to ".len()..];
        let server = rest.split_whitespace().next()?.to_string();
        return Some(ParsedLogEvent::VoiceConnecting(server));
    }
    if line.contains("rustcord::voice_call] voice: connected") {
        return Some(ParsedLogEvent::VoiceConnected);
    }
    if let Some(pos) = line.find("voice: UDP ping ") {
        let rest = &line[pos + "voice: UDP ping ".len()..];
        if let Some(rtt_ms) = parse_leading_u32(rest) {
            return Some(ParsedLogEvent::VoiceUdpPing { rtt_ms });
        }
    }
    if let Some(pos) = line.find("voice health (") {
        return parse_voice_health(&line[pos..]);
    }
    if let Some(pos) = line.find("voice: giving up after ") {
        let rest = &line[pos + "voice: giving up after ".len()..];
        let attempts = parse_leading_u32(rest).unwrap_or(0);
        let reason = rest
            .split_once(": ")
            .map(|(_, r)| r.trim().to_string())
            .unwrap_or_else(|| rest.trim().to_string());
        return Some(ParsedLogEvent::VoiceGaveUp { attempts, reason });
    }
    if let Some(pos) = line.find("voice: rejoin ") {
        let rest = &line[pos + "voice: rejoin ".len()..];
        let attempt = parse_leading_u32(rest).unwrap_or(1);
        let reason = rest
            .split_once(": ")
            .map(|(_, r)| r.trim().to_string())
            .unwrap_or_else(|| rest.trim().to_string());
        return Some(ParsedLogEvent::VoiceRejoin { attempt, reason });
    }
    if let Some(pos) = line.find("voice: disconnected (") {
        let rest = &line[pos + "voice: disconnected (".len()..];
        if let Some(inner) = rest.strip_prefix("Some(\"") {
            let reason = inner
                .split_once("\")")
                .map(|(r, _)| r.to_string())
                .unwrap_or_else(|| inner.to_string());
            return Some(ParsedLogEvent::VoiceDisconnected { reason });
        }
        return None;
    }
    if line.contains("o servidor de voz não respondeu")
        || line.contains("o servidor de voz nao respondeu")
        || line.contains("voice server did not respond")
    {
        return Some(ParsedLogEvent::VoiceTimeout {
            reason: "voice server did not respond".into(),
        });
    }
    if line.contains("voice: joined on another device; leaving")
        || line.contains("voice: left")
        || line.contains("voice: leaving")
    {
        return Some(ParsedLogEvent::VoiceLeft);
    }
    if let Some(pos) = line.find("watch: requesting ") {
        let key = line[pos + "watch: requesting ".len()..].trim().to_string();
        return Some(ParsedLogEvent::WatchRequesting(key));
    }
    if line.contains("watch: connecting") {
        return Some(ParsedLogEvent::WatchConnecting(extract_paren_stream_id(line)));
    }
    if line.contains("watch: waiting for another participant") {
        return Some(ParsedLogEvent::WatchWaitingForPeer(extract_paren_stream_id(line)));
    }
    if line.contains("watch: connected") {
        return Some(ParsedLogEvent::WatchConnected(extract_paren_stream_id(line)));
    }
    if let Some(pos) = line.find("go live: requesting ") {
        let target = line[pos + "go live: requesting ".len()..].trim().to_string();
        return Some(ParsedLogEvent::GoLiveRequesting(target));
    }
    if line.contains("go live: connecting") {
        return Some(ParsedLogEvent::GoLiveConnecting(extract_paren_stream_id(line)));
    }
    if line.contains("go live: waiting for another participant") {
        return Some(ParsedLogEvent::GoLiveWaitingForPeer(extract_paren_stream_id(line)));
    }
    if line.contains("go live: live (") {
        return Some(ParsedLogEvent::GoLiveLive(extract_paren_stream_id(line)));
    }
    if let Some(pos) = line.find("go live rate: target ") {
        if let Some(arrow) = line[pos..].find("-> ") {
            let after = &line[pos + arrow + 3..];
            if let Some(kbps) = parse_leading_u32(after) {
                return Some(ParsedLogEvent::GoLiveRate { kbps });
            }
        }
    }
    if let Some(pos) = line.find("Go Live receive (10 s): ") {
        let rest = &line[pos + "Go Live receive (10 s): ".len()..];
        let complete = parse_leading_u32(rest).unwrap_or(0);
        let incomplete = rest
            .find("pictures complete, ")
            .and_then(|p| parse_leading_u32(&rest[p + "pictures complete, ".len()..]))
            .unwrap_or(0);
        let lost = rest
            .find("repaired, ")
            .and_then(|p| parse_leading_u32(&rest[p + "repaired, ".len()..]))
            .unwrap_or(0);
        let waited_keyframe = rest
            .find("too late; ")
            .and_then(|p| parse_leading_u32(&rest[p + "too late; ".len()..]))
            .unwrap_or(0);
        return Some(ParsedLogEvent::GoLiveReceiveHealth {
            complete,
            incomplete,
            lost,
            waited_keyframe,
        });
    }
    if let Some(pos) = line.find("Go Live video stalled in the last 10 s: ") {
        let detail = line[pos + "Go Live video stalled in the last 10 s: ".len()..]
            .trim()
            .to_string();
        return Some(ParsedLogEvent::GoLiveVideoStalled { detail });
    }
    if line.contains("watch: stopping")
        || line.contains("go live: stopping")
        || line.contains("go live: nothing was picked")
    {
        return Some(ParsedLogEvent::WatchStopped);
    }
    if let Some(pos) = line.find("rustcord::golive] stream ") {
        let rest = &line[pos + "rustcord::golive] stream ".len()..];
        if let Some((key, tail)) = rest.split_once(" ended:") {
            let key = key.trim();
            if !key.is_empty() {
                let tail_t = tail.trim();
                let reason = if tail_t.eq_ignore_ascii_case("None") || tail_t.is_empty() {
                    None
                } else if let Some(inner) = tail_t.strip_prefix("Some(\"") {
                    Some(
                        inner
                            .split_once("\")")
                            .map(|(r, _)| r.to_string())
                            .unwrap_or_else(|| inner.to_string()),
                    )
                } else {
                    Some(tail_t.to_string())
                };
                return Some(ParsedLogEvent::StreamEnded {
                    stream_id: key.to_string(),
                    reason,
                });
            }
        }
    }
    if let Some(pos) = line.find("go live stats: ") {
        let stats = &line[pos + "go live stats: ".len()..];
        let waiting_for_peer = stats.contains("waiting for another participant");
        let (codec, resolution, fps, kbps, dropped, keyframe_requests) =
            parse_stream_stats_fragment(stats)?;
        return Some(ParsedLogEvent::GoLiveStats {
            codec,
            resolution,
            fps,
            kbps,
            dropped,
            keyframe_requests,
            waiting_for_peer,
        });
    }
    if let Some(pos) = line.find("watch stats ") {
        let after = &line[pos + "watch stats ".len()..];
        let stats = after.split_once("): ")?.1;
        let (codec, resolution, fps, kbps, dropped, keyframe_requests) =
            parse_stream_stats_fragment(stats)?;
        return Some(ParsedLogEvent::WatchStats {
            codec,
            resolution,
            fps,
            kbps,
            dropped,
            keyframe_requests,
        });
    }
    None
}

fn parse_stream_stats_fragment(stats: &str) -> Option<(String, String, u32, u32, u32, u32)> {
    let mut parts = stats.split_whitespace();
    let codec = parts.next()?.to_string();
    let resolution = parts.next()?.to_string();
    let fps: u32 = parts.next()?.strip_suffix("fps")?.parse().ok()?;
    let kbps: u32 = parts.next()?.strip_suffix("kbps")?.parse().ok()?;
    let dropped = stats
        .find("dropped ")
        .and_then(|p| parse_leading_u32(&stats[p + "dropped ".len()..]))
        .unwrap_or(0);
    let keyframe_requests = stats
        .find("keyframe requests ")
        .and_then(|p| parse_leading_u32(&stats[p + "keyframe requests ".len()..]))
        .unwrap_or(0);
    Some((codec, resolution, fps, kbps, dropped, keyframe_requests))
}

/// Returns true when RustCord's `Go Live video stalled in the last 10 s` report proves
/// the network delivered complete frames cleanly (0 rejected, >0 routed, 0 incomplete, >0 complete before DAVE),
/// meaning it was a static screen / local DAVE hiccup rather than a VPN/MTU failure.
pub fn is_clean_network_video_stall(detail: &str) -> bool {
    let rejected = parse_leading_u32(detail);
    let routed = detail
        .find("packets, ")
        .and_then(|p| parse_leading_u32(&detail[p + "packets, ".len()..]));
    let incomplete = detail
        .find("), ")
        .and_then(|p| parse_leading_u32(&detail[p + "), ".len()..]));
    let complete_before_dave = detail
        .find("incomplete pictures, ")
        .and_then(|p| parse_leading_u32(&detail[p + "incomplete pictures, ".len()..]));
    rejected == Some(0)
        && routed.is_some_and(|n| n > 0)
        && incomplete == Some(0)
        && complete_before_dave.is_some_and(|n| n > 0)
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let digits: String = s
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_voice_health(fragment: &str) -> Option<ParsedLogEvent> {
    let (header, body) = fragment.split_once("):")?;
    let rx_pos = header.find("packets received")?;
    let packets_rx = header[..rx_pos]
        .trim_end()
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let concealed = body
        .find("packets concealed ")
        .and_then(|p| parse_leading_u32(&body[p + "packets concealed ".len()..]))
        .unwrap_or(0);
    let playback_gaps = body
        .find("playback gaps ")
        .and_then(|p| parse_leading_u32(&body[p + "playback gaps ".len()..]))
        .unwrap_or(0);
    let worst_tick_delay_ms = body
        .find("worst tick delay ")
        .and_then(|p| parse_leading_u32(&body[p + "worst tick delay ".len()..]))
        .unwrap_or(0);
    Some(ParsedLogEvent::VoiceHealth {
        packets_rx,
        concealed,
        playback_gaps,
        worst_tick_delay_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rustcord_0460_lines_accurately() {
        assert_eq!(
            parse_rustcord_log_line("[2001-01-01T02:00:00.001Z INFO  rustcord] RustCord 0.4.60 starting"),
            Some(ParsedLogEvent::Starting {
                version: "0.4.60".into()
            })
        );
        assert_eq!(
            parse_rustcord_log_line("[2001-01-01T02:00:05.100Z INFO  voice::transport] voice: UDP ping 4987 ms"),
            Some(ParsedLogEvent::VoiceUdpPing { rtt_ms: 4987 })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:10.000Z INFO  rustcord::golive] go live: waiting for another participant to join the stream (stream 4); no video is sent until then"
            ),
            Some(ParsedLogEvent::GoLiveWaitingForPeer(Some("4".into())))
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:20.000Z INFO  rustcord::golive] go live stats: H264 1920x1080 0fps 0kbps via  (dropped 0, keyframe requests 0) (waiting for another participant to join; no video is sent until then)"
            ),
            Some(ParsedLogEvent::GoLiveStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 0,
                keyframe_requests: 0,
                waiting_for_peer: true,
            })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:25.000Z INFO  rustcord::voice_call] voice: rejoin 2 in 2s: Voice audio path lost after a network change"
            ),
            Some(ParsedLogEvent::VoiceRejoin {
                attempt: 2,
                reason: "Voice audio path lost after a network change".into()
            })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:26.000Z INFO  rustcord::voice_call] voice: disconnected (Some(\"Discord voice heartbeat was not acknowledged; rejoin the call\"), call 9)"
            ),
            Some(ParsedLogEvent::VoiceDisconnected {
                reason: "Discord voice heartbeat was not acknowledged; rejoin the call".into()
            })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:30.000Z WARN  voice::health] voice health (30 s, 695 packets received): packets concealed 24, playback gaps 1; worst tick delay 3 ms"
            ),
            Some(ParsedLogEvent::VoiceHealth {
                packets_rx: 695,
                concealed: 24,
                playback_gaps: 1,
                worst_tick_delay_ms: 3,
            })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:35.000Z INFO  voice::stream] Go Live receive (10 s): 12 pictures complete, 3 incomplete; packets 4 repaired, 5 lost, 1 repaired too late; 2 pictures waited for a keyframe, 0 decoded late"
            ),
            Some(ParsedLogEvent::GoLiveReceiveHealth {
                complete: 12,
                incomplete: 3,
                lost: 5,
                waited_keyframe: 2,
            })
        );
        assert_eq!(
            parse_rustcord_log_line(
                "[2001-01-01T02:00:40.000Z WARN  voice::stream] Go Live video stalled in the last 10 s: 12 rejected H264/RTX packets, 5 routed packets (0 unknown SSRC), 3 incomplete pictures, 0 complete before DAVE"
            ),
            Some(ParsedLogEvent::GoLiveVideoStalled {
                detail: "12 rejected H264/RTX packets, 5 routed packets (0 unknown SSRC), 3 incomplete pictures, 0 complete before DAVE".into()
            })
        );
    }

    #[test]
    fn waiting_for_peer_prevents_flowing_flag() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveWaitingForPeer(Some("4".into())), now);
        assert!(tailer.telemetry.waiting_for_peer);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::WaitingForPeer);
        assert!(tailer.telemetry.video_flowing_since.is_none());

        tailer.apply_event(
            &ParsedLogEvent::GoLiveStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 30,
                kbps: 3000,
                dropped: 0,
                keyframe_requests: 0,
                waiting_for_peer: false,
            },
            now,
        );
        assert!(!tailer.telemetry.waiting_for_peer);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);
        assert!(tailer.telemetry.video_flowing_since.is_some());
    }

    #[test]
    fn ignores_other_users_stream_ended_event() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveRequesting("Screen".into()), now);
        tailer.apply_event(&ParsedLogEvent::GoLiveLive(Some("2".into())), now);
        tailer.telemetry.last_stream_key = Some("guild:1:channel:2:me".into());
        tailer.telemetry.watch_phase = WatchPhase::Flowing;

        let ev = parse_rustcord_log_line(
            "[2001-01-01T02:01:00.000Z INFO  rustcord::golive] stream guild:1:channel:2:friend ended: closed",
        )
        .unwrap();
        tailer.apply_event(&ev, now);
        assert!(tailer.telemetry.is_broadcasting);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);

        let ev_other_id = parse_rustcord_log_line(
            "[2001-01-01T02:01:10.000Z INFO  rustcord::golive] stream 99 ended: None",
        )
        .unwrap();
        tailer.apply_event(&ev_other_id, now);
        assert!(tailer.telemetry.is_broadcasting);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);

        let ev_drop = parse_rustcord_log_line(
            "[2001-01-01T02:02:00.000Z INFO  rustcord::golive] stream 2 ended: Some(\"Discord stream connection lost\")",
        )
        .unwrap();
        tailer.apply_event(&ev_drop, now);
        assert!(!tailer.telemetry.is_broadcasting);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Idle);
        assert_eq!(
            tailer.telemetry.last_stream_drop_reason.as_deref(),
            Some("Discord stream connection lost")
        );
        assert!(tailer.telemetry.last_stream_drop_at.is_some());
    }

    #[test]
    fn detects_and_clears_broadcaster_pli_storm() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveLive(Some("3".into())), now);

        // Healthy baseline: 1 -> 1 (delta 0)
        let stat = |kf| ParsedLogEvent::GoLiveStats {
            codec: "H264".into(),
            resolution: "1920x1080".into(),
            fps: 30,
            kbps: 4500,
            dropped: 0,
            keyframe_requests: kf,
            waiting_for_peer: false,
        };
        tailer.apply_event(&stat(1), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());
        tailer.apply_event(&stat(2), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());

        // Real-world PLI storm: 2 -> 12 (+10 in 10s)
        tailer.apply_event(&stat(12), now);
        assert!(tailer.telemetry.pli_storm_since.is_some());
        assert_eq!(tailer.telemetry.keyframe_request_delta, 10);

        // Recovers: 12 -> 12 (delta 0)
        tailer.apply_event(&stat(12), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());
        assert_eq!(tailer.telemetry.consecutive_pli_storm_ticks, 0);
    }

    #[test]
    fn first_stats_sample_with_high_kf_does_not_false_trigger_pli_storm() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveLive(Some("7".into())), now);
        let stat = |kf| ParsedLogEvent::GoLiveStats {
            codec: "H264".into(),
            resolution: "1920x1080".into(),
            fps: 30,
            kbps: 4500,
            dropped: 0,
            keyframe_requests: kf,
            waiting_for_peer: false,
        };
        // Mid-stream backfill starting at kf=50 must NOT trigger PLI storm.
        tailer.apply_event(&stat(50), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());
        assert_eq!(tailer.telemetry.keyframe_request_delta, 0);
        // Subsequent jump 50 -> 60 (+10) DOES trigger PLI storm.
        tailer.apply_event(&stat(60), now);
        assert!(tailer.telemetry.pli_storm_since.is_some());
        assert_eq!(tailer.telemetry.keyframe_request_delta, 10);
    }

    #[test]
    fn voice_health_and_udp_ping_mark_voice_connected() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        assert!(!tailer.telemetry.voice_connected);

        tailer.apply_event(&ParsedLogEvent::VoiceUdpPing { rtt_ms: 42 }, now);
        assert!(tailer.telemetry.voice_connected);

        tailer.apply_event(&ParsedLogEvent::VoiceLeft, now);
        assert!(!tailer.telemetry.voice_connected);

        tailer.apply_event(
            &ParsedLogEvent::VoiceHealth {
                packets_rx: 120,
                concealed: 0,
                playback_gaps: 0,
                worst_tick_delay_ms: 1,
            },
            now,
        );
        assert!(tailer.telemetry.voice_connected);
    }

    #[test]
    fn detects_broadcaster_congestion_collapse_and_ignores_brief_low_kbps_dip() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveLive(Some("13".into())), now);
        let stat = |kbps, kf| ParsedLogEvent::GoLiveStats {
            codec: "H264".into(),
            resolution: "1920x1080".into(),
            fps: 27,
            kbps,
            dropped: 350,
            keyframe_requests: kf,
            waiting_for_peer: false,
        };
        // Exact real-world sequence from message(4).txt: 3896 -> 1334 (+7) -> 363 (+4)
        tailer.apply_event(&stat(3896, 1), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());
        tailer.apply_event(&stat(1334, 8), now);
        assert!(tailer.telemetry.pli_storm_since.is_some());
        tailer.apply_event(&stat(363, 12), now);
        assert!(tailer.telemetry.pli_storm_since.is_some());
        // Low bitrate with small delta (413 kbps, +1) must NOT clear congestion alarm prematurely.
        tailer.apply_event(&stat(413, 13), now);
        assert!(tailer.telemetry.pli_storm_since.is_some());
        // Real recovery (>= 1200 kbps, delta <= 1) clears it cleanly.
        tailer.apply_event(&stat(3200, 13), now);
        assert!(tailer.telemetry.pli_storm_since.is_none());
    }

    #[test]
    fn watch_stats_0fps_with_nonzero_kbps_and_high_loss_keep_stall() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("12".into())), now);
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 30,
                kbps: 4000,
                dropped: 0,
                keyframe_requests: 1,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);

        // Viewer gets severe packet loss (from real rustcord.log): 152 complete, 97 incomplete, 307 lost.
        tailer.apply_event(
            &ParsedLogEvent::GoLiveReceiveHealth {
                complete: 152,
                incomplete: 97,
                lost: 307,
                waited_keyframe: 132,
            },
            now,
        );
        assert!(tailer.telemetry.video_stalled_at.is_some());

        // 0fps with 150kbps and kf=20 must mark StuckZeroKbps and keep video_stalled_at!
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 150,
                dropped: 299,
                keyframe_requests: 20,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::StuckZeroKbps);
        assert!(tailer.telemetry.video_stalled_at.is_some());
    }

    #[test]
    fn voice_joining_and_server_clear_voice_connected() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::VoiceConnected, now);
        assert!(tailer.telemetry.voice_connected);

        let ev = parse_rustcord_log_line(
            "[2001-01-02T12:00:00.000Z INFO  rustcord::voice_call] voice: joining channel 123456789012345678 (mute false deaf false)",
        )
        .unwrap();
        assert_eq!(ev, ParsedLogEvent::VoiceJoining);
        tailer.apply_event(&ev, now);
        assert!(!tailer.telemetry.voice_connected);

        tailer.apply_event(&ParsedLogEvent::VoiceConnected, now);
        assert!(tailer.telemetry.voice_connected);
        tailer.apply_event(&ParsedLogEvent::VoiceServer("c-test1-00000000".into()), now);
        assert!(!tailer.telemetry.voice_connected);
    }

    #[test]
    fn static_screen_low_fps_is_flowing_and_cumulative_kf_does_not_false_stall() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("5".into())), now);
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 4,
                kbps: 198,
                dropped: 0,
                keyframe_requests: 1,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);

        // Stream previously flowed well and accumulated kf=12 over 20 min.
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 30,
                kbps: 3000,
                dropped: 0,
                keyframe_requests: 12,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);

        // Static screen at 0fps with delta=0 (kf still 12) must NOT trigger StuckZeroKbps!
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 0,
                keyframe_requests: 12,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Flowing);
        assert!(tailer.telemetry.stuck_since.is_none());

        // Active keyframe storm (12 -> 16, delta=4) with new dropped frames at 0fps DOES trigger StuckZeroKbps.
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 5,
                keyframe_requests: 16,
            },
            now,
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::StuckZeroKbps);
        assert!(tailer.telemetry.video_flowing_since.is_some());
    }

    #[test]
    fn clean_network_video_stall_does_not_set_video_stalled_at() {
        // Exact replay of message(6).txt lines 18:51:36 -> 18:51:56.
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("3".into())), now);
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 60,
                kbps: 6780,
                dropped: 291,
                keyframe_requests: 60,
            },
            now,
        );
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 1,
                kbps: 387,
                dropped: 291,
                keyframe_requests: 75,
            },
            now,
        );
        let stall_detail = "0 rejected H264/RTX packets, 277 routed packets (0 unknown SSRC), 0 incomplete pictures, 28 complete before DAVE";
        assert!(is_clean_network_video_stall(stall_detail));
        tailer.apply_event(
            &ParsedLogEvent::GoLiveVideoStalled {
                detail: stall_detail.into(),
            },
            now,
        );
        assert!(tailer.telemetry.video_stalled_at.is_none());
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 1,
                kbps: 0,
                dropped: 291,
                keyframe_requests: 80,
            },
            now,
        );
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 291,
                keyframe_requests: 87,
            },
            now,
        );
        assert!(tailer.telemetry.video_stalled_at.is_none());
        assert_ne!(tailer.telemetry.watch_phase, WatchPhase::StuckZeroKbps);
        assert!(tailer.telemetry.video_flowing_since.is_some());
    }

    #[test]
    fn real_network_video_stall_sets_video_stalled_at() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        let blackhole = "0 rejected H264/RTX packets, 0 routed packets (0 unknown SSRC), 0 incomplete pictures, 0 complete before DAVE";
        assert!(!is_clean_network_video_stall(blackhole));
        tailer.apply_event(
            &ParsedLogEvent::GoLiveVideoStalled {
                detail: blackhole.into(),
            },
            now,
        );
        assert!(tailer.telemetry.video_stalled_at.is_some());

        let mut tailer2 = RustCordLogTailer::new();
        let lossy = "12 rejected H264/RTX packets, 5 routed packets (0 unknown SSRC), 3 incomplete pictures, 0 complete before DAVE";
        assert!(!is_clean_network_video_stall(lossy));
        tailer2.apply_event(
            &ParsedLogEvent::GoLiveVideoStalled {
                detail: lossy.into(),
            },
            now,
        );
        assert!(tailer2.telemetry.video_stalled_at.is_some());
    }

    #[test]
    fn static_broadcaster_screen_does_not_false_trigger_pli_storm() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        tailer.apply_event(&ParsedLogEvent::GoLiveLive(Some("2".into())), now);
        tailer.apply_event(
            &ParsedLogEvent::GoLiveStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 40,
                kbps: 2304,
                dropped: 4303,
                keyframe_requests: 113,
                waiting_for_peer: false,
            },
            now,
        );
        tailer.apply_event(
            &ParsedLogEvent::GoLiveStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 1,
                kbps: 77,
                dropped: 4303,
                keyframe_requests: 119,
                waiting_for_peer: false,
            },
            now,
        );
        assert!(tailer.telemetry.pli_storm_since.is_none());
        tailer.apply_event(
            &ParsedLogEvent::GoLiveStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 60,
                dropped: 4303,
                keyframe_requests: 124,
                waiting_for_peer: false,
            },
            now,
        );
        assert!(tailer.telemetry.pli_storm_since.is_none());
    }

    #[test]
    fn paired_voice_disconnect_and_path_lost_rejoin_1_do_not_false_timeout_or_double_count() {
        let mut tailer = RustCordLogTailer::new();
        let now = Instant::now();
        let disc = parse_rustcord_log_line(
            "[2001-01-03T12:00:00.871Z INFO  rustcord::voice_call] voice: disconnected (Some(\"Voice audio path lost after a network change\"), call 2)",
        )
        .expect("should parse disconnect");
        let rejoin1 = parse_rustcord_log_line(
            "[2001-01-03T12:00:00.871Z INFO  rustcord::voice_call] voice: rejoin 1 in 1s: Voice audio path lost after a network change",
        )
        .expect("should parse rejoin 1");
        let rejoin2 = parse_rustcord_log_line(
            "[2001-01-03T12:00:03.000Z INFO  rustcord::voice_call] voice: rejoin 2 in 2s: Voice audio path lost after a network change",
        )
        .expect("should parse rejoin 2");

        tailer.apply_event(&disc, now);
        tailer.apply_event(&rejoin1, now + Duration::from_millis(50));

        assert_eq!(tailer.telemetry.voice_disconnect_count, 1);
        assert_eq!(tailer.telemetry.voice_disconnect_times.len(), 1);
        assert!(!tailer.telemetry.voice_timed_out);

        tailer.apply_event(&rejoin2, now + Duration::from_secs(2));
        assert_eq!(tailer.telemetry.voice_disconnect_count, 2);
        assert_eq!(tailer.telemetry.voice_disconnect_times.len(), 2);
        assert!(tailer.telemetry.voice_timed_out);
    }

    #[test]
    fn watch_stats_0fps_0kbps_after_15s_with_slow_keyframe_requests_marks_stuck() {
        let mut tailer = RustCordLogTailer::new();
        let t0 = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("14".into())), t0);
        // +8s: kf=3 still within initial grace (<15s) -> stays Connected
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 0,
                keyframe_requests: 3,
            },
            t0 + Duration::from_secs(8),
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Connected);
        assert!(tailer.telemetry.stuck_since.is_none());

        // +18s: kf=4 after 15s stuck at 0fps 0kbps -> marks StuckZeroKbps
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 0,
                keyframe_requests: 4,
            },
            t0 + Duration::from_secs(18),
        );
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::StuckZeroKbps);
        assert!(tailer.telemetry.stuck_since.is_some());

        // Static screen after video already flowed (peak_stream_kbps > 0) must not false-trigger
        let mut flowing = RustCordLogTailer::new();
        flowing.apply_event(&ParsedLogEvent::WatchConnected(Some("15".into())), t0);
        flowing.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 30,
                kbps: 2000,
                dropped: 0,
                keyframe_requests: 2,
            },
            t0 + Duration::from_secs(2),
        );
        flowing.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 0,
                kbps: 0,
                dropped: 0,
                keyframe_requests: 5,
            },
            t0 + Duration::from_secs(20),
        );
        assert_eq!(flowing.telemetry.watch_phase, WatchPhase::Flowing);
        assert!(flowing.telemetry.stuck_since.is_none());
    }

    #[test]
    fn consecutive_zero_flow_stalls_increment_on_aborted_stalled_streams_and_clear_on_flow() {
        let mut tailer = RustCordLogTailer::new();
        let t0 = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("8".into())), t0);
        tailer.apply_event(
            &ParsedLogEvent::GoLiveVideoStalled {
                detail: "0 rejected H264/RTX packets, 0 routed packets (0 unknown SSRC), 0 incomplete pictures, 0 complete before DAVE".into(),
            },
            t0 + Duration::from_secs(10),
        );
        tailer.apply_event(&ParsedLogEvent::WatchStopped, t0 + Duration::from_secs(12));
        assert_eq!(tailer.telemetry.consecutive_zero_flow_stalls, 1);
        assert!(tailer.telemetry.last_zero_flow_stall_at.is_some());

        // Second aborted stream with zero flow increments the streak
        tailer.apply_event(
            &ParsedLogEvent::WatchConnected(Some("10".into())),
            t0 + Duration::from_secs(15),
        );
        tailer.apply_event(
            &ParsedLogEvent::GoLiveVideoStalled {
                detail: "0 rejected H264/RTX packets, 0 routed packets (0 unknown SSRC), 0 incomplete pictures, 0 complete before DAVE".into(),
            },
            t0 + Duration::from_secs(25),
        );
        tailer.apply_event(&ParsedLogEvent::WatchStopped, t0 + Duration::from_secs(28));
        assert_eq!(tailer.telemetry.consecutive_zero_flow_stalls, 2);

        // Video flowing clears the streak immediately
        tailer.apply_event(
            &ParsedLogEvent::WatchStats {
                codec: "H264".into(),
                resolution: "1920x1080".into(),
                fps: 30,
                kbps: 2200,
                dropped: 0,
                keyframe_requests: 1,
            },
            t0 + Duration::from_secs(35),
        );
        assert_eq!(tailer.telemetry.consecutive_zero_flow_stalls, 0);
        assert!(tailer.telemetry.last_zero_flow_stall_at.is_none());
    }

    #[test]
    fn reset_stream_timers_preserves_connected_baseline_for_stuck_detection() {
        let mut tailer = RustCordLogTailer::new();
        let t0 = Instant::now();
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("4".into())), t0);
        tailer.reset_stream_timers();
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Connected);
        assert!(tailer.telemetry.watch_connected_at.is_some());

        tailer.apply_event(&ParsedLogEvent::WatchStopped, t0 + Duration::from_secs(2));
        tailer.reset_stream_timers();
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Idle);
        assert!(tailer.telemetry.watch_connected_at.is_none());
    }

    #[test]
    fn switching_log_path_clears_previous_session_state() {
        let mut tailer = RustCordLogTailer::new();
        let t0 = Instant::now();
        tailer.initialized = true;
        tailer.current_path = Some(PathBuf::from(r"C:\fake\rustcord-old.log"));
        tailer.apply_event(&ParsedLogEvent::VoiceConnected, t0);
        tailer.apply_event(&ParsedLogEvent::WatchConnected(Some("7".into())), t0);
        assert!(tailer.telemetry.voice_connected);
        assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Connected);

        let (_, is_backfill) = tailer.poll();
        if tailer.current_path.as_deref() != Some(std::path::Path::new(r"C:\fake\rustcord-old.log")) {
            assert!(is_backfill);
            assert!(!tailer.telemetry.voice_connected);
            assert_eq!(tailer.telemetry.watch_phase, WatchPhase::Idle);
        }
    }
}
