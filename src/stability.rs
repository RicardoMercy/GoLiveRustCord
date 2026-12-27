//! Pure deterministic stability watchdog & Economy Mode decision engine.
//! Directly prevents the 5000ms ping / voice disconnect instability observed in Brazil
//! and fixes RustCord 0.4.60 `WaitingForPeer` premature Economy release.

use crate::config::EconomyMode;
use crate::rustcord_log::{RustCordTelemetry, WatchPhase};
use std::time::{Duration, Instant};

pub const STARTUP_GRACE_SECS: u64 = 6;
pub const CRITICAL_PING_MS: u32 = 2000;
pub const FAILOVER_COOLDOWN_SECS: u64 = 15;
pub const MAX_FAILOVERS_PER_WINDOW: usize = 3;
pub const FAILOVER_WINDOW_SECS: u64 = 180;
pub const WAITING_FOR_PEER_MAX_HOLD_SECS: u64 = 60;
pub const STALL_FAILOVER_SECS: u64 = 12;
pub const ISP_CUT_WINDOW_SECS: u64 = 60;
pub const MAX_MIDLIVE_RECOVERIES: u32 = 2;
pub const STANDBY_IDLE_DISMISS_SECS: u64 = 45;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StandbyAction {
    HoldStandby,
    ResumeTemporary { reason: String },
    ResumeAndLock { reason: String },
    DismissStandby { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StabilityAction {
    Healthy,
    StepDownMtu { next_mtu: u16, reason: String },
    AutoFailover { reason: String, mark_cooldown: bool },
    EmergencyRelease { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconomyDecision {
    pub release_reason: Option<String>,
    pub countdown_secs: Option<u64>,
    pub hold_note: Option<String>,
}

pub struct StabilityInput<'a> {
    pub now: Instant,
    pub tunnel_uptime_secs: u64,
    pub telemetry: &'a RustCordTelemetry,
    pub wiresock_handshake_failed: bool,
    pub wiresock_error_detail: Option<&'a str>,
    pub auto_failover_enabled: bool,
    pub failover_timestamps: &'a [Instant],
    pub economy_mode: EconomyMode,
    pub active_mtu: u16,
    pub last_mtu_stepdown_at: Option<Instant>,
}

fn finalize_failover(reason: String, recent_count: usize) -> StabilityAction {
    if recent_count >= MAX_FAILOVERS_PER_WINDOW {
        StabilityAction::EmergencyRelease {
            reason: format!(
                "Instabilidade persistente após {recent_count} trocas — VPN liberada por segurança para rede direta ({reason})"
            ),
        }
    } else {
        StabilityAction::AutoFailover {
            reason: format!("{reason} — trocando de rota automaticamente…"),
            mark_cooldown: true,
        }
    }
}

/// Evaluates whether the active tunnel is experiencing instability (5000ms ping,
/// disconnect/rejoin storm, WireSock handshake failure, sustained stream stall,
/// UDP MTU black-hole, or severe voice packet loss) and should step down MTU or
/// automatically rotate to another route.
pub fn evaluate_tunnel_stability(input: &StabilityInput<'_>) -> StabilityAction {
    if input.tunnel_uptime_secs < STARTUP_GRACE_SECS {
        return StabilityAction::Healthy;
    }

    // Thrash guard: respect minimum cooldown between consecutive failover or MTU step-down actions
    if let Some(&last) = input.failover_timestamps.last() {
        if input.now.saturating_duration_since(last) < Duration::from_secs(FAILOVER_COOLDOWN_SECS) {
            return StabilityAction::Healthy;
        }
    }
    if let Some(last_step) = input.last_mtu_stepdown_at {
        if input.now.saturating_duration_since(last_step) < Duration::from_secs(FAILOVER_COOLDOWN_SECS) {
            return StabilityAction::Healthy;
        }
    }
    let recent_count = input
        .failover_timestamps
        .iter()
        .filter(|&&t| input.now.saturating_duration_since(t) < Duration::from_secs(FAILOVER_WINDOW_SECS))
        .count();

    // 1-3: Small-packet / transport failures — never caused by UDP MTU black-hole, so never step down MTU.
    let transport_reason: Option<String> = if input.wiresock_handshake_failed {
        let detail = input
            .wiresock_error_detail
            .unwrap_or("timeout no handshake WireGuard");
        Some(format!("Falha no WireSock ({detail})"))
    } else if let (Some(rtt), Some(at)) = (
        input.telemetry.last_udp_ping_ms,
        input.telemetry.last_udp_ping_at,
    ) && rtt >= CRITICAL_PING_MS
        && input.now.saturating_duration_since(at) < Duration::from_secs(20)
    {
        // Critical ping spike (>= 2000ms, e.g., the 5000ms Brazil disconnect bug)
        Some(format!("Pico crítico de ping UDP ({rtt} ms)"))
    } else if input.telemetry.voice_timed_out {
        Some("Servidor de voz não respondeu (RTC travado)".into())
    } else {
        let disconnects_30s = input
            .telemetry
            .voice_disconnect_times
            .iter()
            .filter(|&&t| input.now.saturating_duration_since(t) < Duration::from_secs(30))
            .count();
        if disconnects_30s >= 2 {
            Some(format!("Instabilidade na voz ({disconnects_30s} quedas em 30s)"))
        } else {
            None
        }
    };
    if let Some(reason) = transport_reason {
        return if input.auto_failover_enabled {
            finalize_failover(reason, recent_count)
        } else {
            StabilityAction::Healthy
        };
    }

    // 4: Large-packet video stall while handshake is healthy — passive PLPMTUD (RFC 8899).
    // Step down MTU on the current route first (even if auto-failover is disabled, since it keeps the route).
    let stall_reason: Option<&str> = if input.telemetry.watch_phase == WatchPhase::StuckZeroKbps
        && input
            .telemetry
            .stuck_since
            .is_some_and(|s| input.now.saturating_duration_since(s) >= Duration::from_secs(STALL_FAILOVER_SECS))
    {
        Some("Stream travada em 0 kbps com VPN ativa")
    } else if !input.telemetry.waiting_for_peer
        && input
            .telemetry
            .video_stalled_at
            .is_some_and(|s| input.now.saturating_duration_since(s) >= Duration::from_secs(STALL_FAILOVER_SECS))
    {
        Some("Vídeo travado sem quadros novos com VPN ativa")
    } else {
        None
    };
    if let Some(reason) = stall_reason {
        if input.active_mtu > crate::ping::SAFE_WG_MTU {
            return StabilityAction::StepDownMtu {
                next_mtu: crate::ping::SAFE_WG_MTU,
                reason: "Vídeo travado com handshake ativo (possível bloqueio UDP de MTU) — ajustando MTU para 1280…".into(),
            };
        }
        return if input.auto_failover_enabled {
            finalize_failover(reason.to_string(), recent_count)
        } else {
            StabilityAction::Healthy
        };
    }

    // 5: Severe packet loss on voice while NOT about to release via Economy Mode
    if input.auto_failover_enabled
        && input.economy_mode == EconomyMode::Off
        && input
            .telemetry
            .voice_health_at
            .is_some_and(|h| input.now.saturating_duration_since(h) < Duration::from_secs(45))
        && input.telemetry.voice_packets_rx >= 100
        && input.telemetry.voice_loss_pct >= 15
    {
        return finalize_failover(
            format!(
                "Perda severa de voz ({}% em {} pacotes)",
                input.telemetry.voice_loss_pct, input.telemetry.voice_packets_rx
            ),
            recent_count,
        );
    }

    StabilityAction::Healthy
}

/// Evaluates Economy Mode release timing.
/// Holds the VPN while RustCord 0.4.60 reports `waiting_for_peer` (no video is encoded yet).
pub fn evaluate_economy_release(
    now: Instant,
    tunnel_elapsed_secs: u64,
    mode: EconomyMode,
    economy_delay_secs: u32,
    fixed_timer_secs: u32,
    telemetry: &RustCordTelemetry,
) -> EconomyDecision {
    match mode {
        EconomyMode::Off => EconomyDecision {
            release_reason: None,
            countdown_secs: None,
            hold_note: None,
        },
        EconomyMode::FixedTimer => {
            let target = fixed_timer_secs as u64;
            if tunnel_elapsed_secs >= target {
                EconomyDecision {
                    release_reason: Some(format!(
                        "Modo Economia: timer de {target}s concluído — VPN liberada para ping baixo!"
                    )),
                    countdown_secs: None,
                    hold_note: None,
                }
            } else {
                EconomyDecision {
                    release_reason: None,
                    countdown_secs: Some(target - tunnel_elapsed_secs),
                    hold_note: None,
                }
            }
        }
        EconomyMode::OnVideoFlow => {
            if telemetry.is_broadcasting && telemetry.waiting_for_peer {
                let held = telemetry
                    .waiting_for_peer_since
                    .map(|t| now.saturating_duration_since(t).as_secs())
                    .unwrap_or(0);
                if held < WAITING_FOR_PEER_MAX_HOLD_SECS {
                    return EconomyDecision {
                        release_reason: None,
                        countdown_secs: None,
                        hold_note: Some(format!(
                            "Aguardando 1º espectador para liberar VPN… ({held}s / {WAITING_FOR_PEER_MAX_HOLD_SECS}s)"
                        )),
                    };
                }
            }
            if let Some(since) = telemetry.video_flowing_since {
                let stable = now.saturating_duration_since(since).as_secs();
                let target = economy_delay_secs as u64;
                if stable >= target {
                    let label = if telemetry.is_broadcasting {
                        "sua Go Live fluindo"
                    } else {
                        "vídeo fluindo"
                    };
                    return EconomyDecision {
                        release_reason: Some(format!(
                            "Modo Economia: {label} ({}fps / {}kbps) — VPN liberada para ping baixo!",
                            telemetry.last_fps, telemetry.last_kbps
                        )),
                        countdown_secs: None,
                        hold_note: None,
                    };
                }
                return EconomyDecision {
                    release_reason: None,
                    countdown_secs: Some(target - stable),
                    hold_note: None,
                };
            }
            EconomyDecision {
                release_reason: None,
                countdown_secs: None,
                hold_note: None,
            }
        }
        EconomyMode::OnWatchConnected => {
            if telemetry.is_broadcasting && telemetry.waiting_for_peer {
                return EconomyDecision {
                    release_reason: None,
                    countdown_secs: None,
                    hold_note: Some("Aguardando 1º espectador para liberar VPN…".into()),
                };
            }
            if let Some(since) = telemetry.watch_connected_at {
                let stable = now.saturating_duration_since(since).as_secs();
                let target = economy_delay_secs as u64;
                if stable >= target {
                    return EconomyDecision {
                        release_reason: Some(format!(
                            "Modo Economia: stream conectada há {stable}s — VPN liberada para ping baixo!"
                        )),
                        countdown_secs: None,
                        hold_note: None,
                    };
                }
                return EconomyDecision {
                    release_reason: None,
                    countdown_secs: Some(target - stable),
                    hold_note: None,
                };
            }
            EconomyDecision {
                release_reason: None,
                countdown_secs: None,
                hold_note: None,
            }
        }
    }
}

/// Evaluates whether the elevated standby supervisor should stay paused (direct BR ping),
/// resume automatically without UAC on mid-live freeze, lock continuous when the ISP drops
/// direct video right after release, or dismiss cleanly when the stream/RustCord ends.
pub fn evaluate_standby_watch(
    now: Instant,
    standby_since: Instant,
    idle_since: Option<Instant>,
    rustcord_alive: bool,
    force_continuous: bool,
    recovery_count: u32,
    telemetry: &RustCordTelemetry,
) -> StandbyAction {
    if !rustcord_alive {
        return StandbyAction::DismissStandby {
            reason: "RustCord fechado — standby encerrado.".into(),
        };
    }
    if force_continuous {
        return StandbyAction::ResumeAndLock {
            reason: "Túnel contínuo ativado — religando automaticamente…".into(),
        };
    }
    let frozen = !telemetry.waiting_for_peer
        && (telemetry.watch_phase == WatchPhase::StuckZeroKbps
            || telemetry.video_stalled_at.is_some_and(|t| t >= standby_since));
    if frozen {
        let elapsed_standby = now.saturating_duration_since(standby_since).as_secs();
        if elapsed_standby <= ISP_CUT_WINDOW_SECS {
            return StandbyAction::ResumeAndLock {
                reason: "Operadora congelou o vídeo na rede direta — religando automaticamente e mantendo túnel contínuo nesta stream.".into(),
            };
        } else if recovery_count + 1 >= MAX_MIDLIVE_RECOVERIES {
            return StandbyAction::ResumeAndLock {
                reason: "Stream congelou novamente durante a live — mantendo túnel contínuo até encerrar.".into(),
            };
        } else {
            return StandbyAction::ResumeTemporary {
                reason: "Congelamento detectado no meio da live — religando túnel automaticamente…".into(),
            };
        }
    }
    if telemetry.watch_phase == WatchPhase::Idle
        && idle_since.is_some_and(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(STANDBY_IDLE_DISMISS_SECS)
        })
    {
        return StandbyAction::DismissStandby {
            reason: "Stream encerrada — standby limpo automaticamente.".into(),
        };
    }
    StandbyAction::HoldStandby
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input<'a>(
        now: Instant,
        telemetry: &'a RustCordTelemetry,
        failovers: &'a [Instant],
    ) -> StabilityInput<'a> {
        StabilityInput {
            now,
            tunnel_uptime_secs: 20,
            telemetry,
            wiresock_handshake_failed: false,
            wiresock_error_detail: None,
            auto_failover_enabled: true,
            failover_timestamps: failovers,
            economy_mode: EconomyMode::OnVideoFlow,
            active_mtu: crate::ping::SAFE_WG_MTU,
            last_mtu_stepdown_at: None,
        }
    }

    #[test]
    fn triggers_failover_on_5000ms_ping_spike() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.last_udp_ping_ms = Some(5012);
        tel.last_udp_ping_at = Some(now - Duration::from_secs(2));
        let action = evaluate_tunnel_stability(&base_input(now, &tel, &[]));
        assert!(matches!(action, StabilityAction::AutoFailover { .. }));
    }

    #[test]
    fn respects_startup_grace_and_cooldown() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.last_udp_ping_ms = Some(5000);
        tel.last_udp_ping_at = Some(now);

        let mut inp = base_input(now, &tel, &[]);
        inp.tunnel_uptime_secs = 2;
        assert_eq!(evaluate_tunnel_stability(&inp), StabilityAction::Healthy);

        let recent_cooldown = [now - Duration::from_secs(5)];
        let inp2 = base_input(now, &tel, &recent_cooldown);
        assert_eq!(evaluate_tunnel_stability(&inp2), StabilityAction::Healthy);
    }

    #[test]
    fn triggers_emergency_release_after_max_failovers() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.last_udp_ping_ms = Some(5000);
        tel.last_udp_ping_at = Some(now);

        let exhausted = [
            now - Duration::from_secs(120),
            now - Duration::from_secs(70),
            now - Duration::from_secs(20),
        ];
        let action = evaluate_tunnel_stability(&base_input(now, &tel, &exhausted));
        assert!(matches!(action, StabilityAction::EmergencyRelease { .. }));
    }

    #[test]
    fn triggers_failover_on_disconnect_storm_and_wiresock_error() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.voice_disconnect_times.push_back(now - Duration::from_secs(10));
        tel.voice_disconnect_times.push_back(now - Duration::from_secs(3));
        assert!(matches!(
            evaluate_tunnel_stability(&base_input(now, &tel, &[])),
            StabilityAction::AutoFailover { .. }
        ));

        let tel_clean = RustCordTelemetry::default();
        let mut inp = base_input(now, &tel_clean, &[]);
        inp.wiresock_handshake_failed = true;
        inp.wiresock_error_detail = Some("handshake timeout");
        assert!(matches!(
            evaluate_tunnel_stability(&inp),
            StabilityAction::AutoFailover { .. }
        ));
    }

    #[test]
    fn economy_holds_while_waiting_for_peer_then_releases_when_flowing() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.is_broadcasting = true;
        tel.waiting_for_peer = true;
        tel.waiting_for_peer_since = Some(now - Duration::from_secs(12));

        let d1 = evaluate_economy_release(now, 15, EconomyMode::OnVideoFlow, 5, 25, &tel);
        assert!(d1.release_reason.is_none());
        assert!(d1.hold_note.is_some());

        tel.waiting_for_peer = false;
        tel.video_flowing_since = Some(now - Duration::from_secs(6));
        tel.last_fps = 60;
        tel.last_kbps = 4500;
        let d2 = evaluate_economy_release(now, 25, EconomyMode::OnVideoFlow, 5, 25, &tel);
        assert!(d2.release_reason.is_some());
    }

    #[test]
    fn standby_locks_when_isp_cuts_within_window() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(18);
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::StuckZeroKbps;
        assert!(matches!(
            evaluate_standby_watch(now, standby_since, None, true, false, 0, &tel),
            StandbyAction::ResumeAndLock { .. }
        ));
    }

    #[test]
    fn standby_recovers_temporarily_on_first_midlive_freeze() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(1200);
        let mut tel = RustCordTelemetry::default();
        tel.video_stalled_at = Some(now - Duration::from_secs(2));
        assert!(matches!(
            evaluate_standby_watch(now, standby_since, None, true, false, 0, &tel),
            StandbyAction::ResumeTemporary { .. }
        ));
    }

    #[test]
    fn standby_locks_on_second_midlive_freeze() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(1200);
        let mut tel = RustCordTelemetry::default();
        tel.video_stalled_at = Some(now - Duration::from_secs(2));
        assert!(matches!(
            evaluate_standby_watch(now, standby_since, None, true, false, 1, &tel),
            StandbyAction::ResumeAndLock { .. }
        ));
    }

    #[test]
    fn standby_resumes_when_force_continuous_enabled() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(120);
        let tel = RustCordTelemetry::default();
        assert!(matches!(
            evaluate_standby_watch(now, standby_since, None, true, true, 0, &tel),
            StandbyAction::ResumeAndLock { .. }
        ));
    }

    #[test]
    fn standby_dismisses_when_rustcord_closed() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(10);
        let tel = RustCordTelemetry::default();
        assert!(matches!(
            evaluate_standby_watch(now, standby_since, None, false, false, 0, &tel),
            StandbyAction::DismissStandby { .. }
        ));
    }

    #[test]
    fn standby_dismisses_after_idle_timeout() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(90);
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::Idle;
        assert!(matches!(
            evaluate_standby_watch(
                now,
                standby_since,
                Some(now - Duration::from_secs(STANDBY_IDLE_DISMISS_SECS)),
                true,
                false,
                0,
                &tel
            ),
            StandbyAction::DismissStandby { .. }
        ));
    }

    #[test]
    fn standby_holds_when_stream_flowing_healthy() {
        let now = Instant::now();
        let standby_since = now - Duration::from_secs(300);
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::Flowing;
        assert_eq!(
            evaluate_standby_watch(now, standby_since, None, true, false, 0, &tel),
            StandbyAction::HoldStandby
        );
    }

    #[test]
    fn steps_down_mtu_on_video_stall_before_failover() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::StuckZeroKbps;
        tel.stuck_since = Some(now - Duration::from_secs(STALL_FAILOVER_SECS));

        let mut inp = base_input(now, &tel, &[]);
        inp.active_mtu = 1380;
        assert!(matches!(
            evaluate_tunnel_stability(&inp),
            StabilityAction::StepDownMtu { next_mtu: 1280, .. }
        ));

        // Even with auto-failover disabled, passive PLPMTUD still fixes MTU on the current route.
        inp.auto_failover_enabled = false;
        assert!(matches!(
            evaluate_tunnel_stability(&inp),
            StabilityAction::StepDownMtu { next_mtu: 1280, .. }
        ));
    }

    #[test]
    fn fails_over_after_mtu_already_at_safe_floor() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::StuckZeroKbps;
        tel.stuck_since = Some(now - Duration::from_secs(STALL_FAILOVER_SECS));

        let mut inp = base_input(now, &tel, &[]);
        inp.active_mtu = 1280;
        assert!(matches!(
            evaluate_tunnel_stability(&inp),
            StabilityAction::AutoFailover { .. }
        ));

        inp.auto_failover_enabled = false;
        assert_eq!(evaluate_tunnel_stability(&inp), StabilityAction::Healthy);
    }

    #[test]
    fn does_not_step_down_mtu_on_handshake_or_ping_spike() {
        let now = Instant::now();
        let tel_clean = RustCordTelemetry::default();
        let mut inp_hs = base_input(now, &tel_clean, &[]);
        inp_hs.active_mtu = 1380;
        inp_hs.wiresock_handshake_failed = true;
        assert!(matches!(
            evaluate_tunnel_stability(&inp_hs),
            StabilityAction::AutoFailover { .. }
        ));

        let mut tel_ping = RustCordTelemetry::default();
        tel_ping.last_udp_ping_ms = Some(5000);
        tel_ping.last_udp_ping_at = Some(now);
        let mut inp_ping = base_input(now, &tel_ping, &[]);
        inp_ping.active_mtu = 1380;
        assert!(matches!(
            evaluate_tunnel_stability(&inp_ping),
            StabilityAction::AutoFailover { .. }
        ));
    }

    #[test]
    fn respects_last_mtu_stepdown_cooldown() {
        let now = Instant::now();
        let mut tel = RustCordTelemetry::default();
        tel.watch_phase = WatchPhase::StuckZeroKbps;
        tel.stuck_since = Some(now - Duration::from_secs(STALL_FAILOVER_SECS));

        let mut inp = base_input(now, &tel, &[]);
        inp.active_mtu = 1280;
        inp.last_mtu_stepdown_at = Some(now - Duration::from_secs(5));
        assert_eq!(evaluate_tunnel_stability(&inp), StabilityAction::Healthy);
    }
}
