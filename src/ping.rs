use crate::win32::{self, IcmpDfProbe};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const DEFAULT_WG_MTU: u16 = 1380;
const MTU_CACHE_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug)]
struct CachedMtu {
    mtu: u16,
    probed_at: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingResult {
    pub avg_ms: Option<u32>,
    pub loss_pct: u32,
}

/// Zero-subprocess native Win32 ICMP echo via iphlpapi.dll (`IcmpSendEcho`).
/// Requires no admin privileges and never spawns `ping.exe`.
pub fn ping_host(host: &str, count: u32) -> PingResult {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return PingResult {
            avg_ms: None,
            loss_pct: 100,
        };
    }

    let Some(ip) = resolve_ipv4(trimmed) else {
        return PingResult {
            avg_ms: None,
            loss_pct: 100,
        };
    };

    let n = count.max(1);
    let mut times = Vec::with_capacity(n as usize);
    for _ in 0..n {
        if let Some(rtt) = win32::icmp_ping_ipv4(ip, 1200) {
            times.push(rtt);
        }
    }
    summarize_rtts(&times, n)
}

pub fn summarize_rtts(times: &[u32], expected_count: u32) -> PingResult {
    if times.is_empty() {
        return PingResult {
            avg_ms: None,
            loss_pct: 100,
        };
    }
    let sum: u64 = times.iter().map(|&t| t as u64).sum();
    let avg = ((sum + (times.len() as u64 / 2)) / times.len() as u64) as u32;
    let total = expected_count.max(times.len() as u32);
    let lost = total.saturating_sub(times.len() as u32);
    let loss_pct = (lost * 100) / total;
    PingResult {
        avg_ms: Some(avg),
        loss_pct,
    }
}

fn mtu_cache() -> &'static Mutex<HashMap<String, CachedMtu>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedMtu>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn cached_wg_mtu(host: &str) -> Option<u16> {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    let guard = mtu_cache().lock().ok()?;
    let entry = guard.get(&key)?;
    if entry.probed_at.elapsed() < MTU_CACHE_TTL {
        Some(entry.mtu)
    } else {
        None
    }
}

pub fn invalidate_mtu_cache() {
    if let Ok(mut guard) = mtu_cache().lock() {
        guard.clear();
    }
}

fn select_mtu_from_probes(mut probe_mtu: impl FnMut(u16) -> IcmpDfProbe) -> u16 {
    let first = probe_mtu(1380);
    let initial = match first {
        IcmpDfProbe::Success(_) => return 1380,
        IcmpDfProbe::PacketTooBig => IcmpDfProbe::PacketTooBig,
        // One fast retry prevents a single random Wi-Fi packet drop from downgrading MTU.
        IcmpDfProbe::Failed => probe_mtu(1380),
    };
    match initial {
        IcmpDfProbe::Success(_) => 1380,
        IcmpDfProbe::PacketTooBig => {
            if matches!(probe_mtu(1360), IcmpDfProbe::Success(_)) {
                1360
            } else {
                1280
            }
        }
        IcmpDfProbe::Failed => {
            if matches!(probe_mtu(1280), IcmpDfProbe::Success(_)) {
                if matches!(probe_mtu(1360), IcmpDfProbe::Success(_)) {
                    1360
                } else {
                    1280
                }
            } else {
                DEFAULT_WG_MTU
            }
        }
    }
}

/// Automatically discovers the safest WireGuard inner MTU (1380 / 1360 / 1280) for `host`
/// using native Win32 Don't-Fragment ICMP probes (`iphlpapi.dll`), cached per host for 15 min.
/// Checks `cancel` before each probe and never pollutes the cache if cancelled.
pub fn discover_optimal_wg_mtu_cancellable(host: &str, cancel: Option<&AtomicBool>) -> u16 {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return DEFAULT_WG_MTU;
    }
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return DEFAULT_WG_MTU;
    }
    if let Some(cached) = cached_wg_mtu(trimmed) {
        return cached;
    }
    let Some(ip) = resolve_ipv4(trimmed) else {
        return DEFAULT_WG_MTU;
    };
    let mut was_cancelled = false;
    let mtu = select_mtu_from_probes(|candidate| {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            was_cancelled = true;
            return IcmpDfProbe::Failed;
        }
        // WireGuard IPv4 adds 60B outer overhead vs 28B ICMP -> inner MTU + 32B payload.
        let payload_len = candidate as usize + 32;
        win32::icmp_probe_df_ipv4(ip, payload_len, 450)
    });
    if was_cancelled || cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return DEFAULT_WG_MTU;
    }
    let key = trimmed.to_ascii_lowercase();
    if let Ok(mut guard) = mtu_cache().lock() {
        guard.insert(
            key,
            CachedMtu {
                mtu,
                probed_at: Instant::now(),
            },
        );
    }
    mtu
}

pub fn discover_optimal_wg_mtu(host: &str) -> u16 {
    discover_optimal_wg_mtu_cancellable(host, None)
}

/// Pre-warms the PMTU cache in the background (max 6 unique hosts) so connecting takes 0 ms.
pub fn prewarm_wg_mtu_hosts(hosts: Vec<String>) {
    let mut seen = HashSet::new();
    let unique: Vec<String> = hosts
        .into_iter()
        .filter_map(|h| {
            let trimmed = h.trim().to_string();
            if trimmed.is_empty() {
                return None;
            }
            let key = trimmed.to_ascii_lowercase();
            if seen.insert(key) && cached_wg_mtu(&trimmed).is_none() {
                Some(trimmed)
            } else {
                None
            }
        })
        .take(6)
        .collect();
    if unique.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        win32::set_current_thread_below_normal();
        for host in unique {
            let _ = discover_optimal_wg_mtu(&host);
        }
    });
}

fn resolve_ipv4(host: &str) -> Option<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    (host, 0)
        .to_socket_addrs()
        .ok()?
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_rtts_and_loss() {
        assert_eq!(
            summarize_rtts(&[105, 107], 2),
            PingResult {
                avg_ms: Some(106),
                loss_pct: 0
            }
        );
        assert_eq!(
            summarize_rtts(&[104], 2),
            PingResult {
                avg_ms: Some(104),
                loss_pct: 50
            }
        );
        assert_eq!(
            summarize_rtts(&[], 2),
            PingResult {
                avg_ms: None,
                loss_pct: 100
            }
        );
    }

    #[test]
    fn rejects_invalid_hosts() {
        assert_eq!(
            ping_host("bad host; calc.exe", 1),
            PingResult {
                avg_ms: None,
                loss_pct: 100
            }
        );
    }

    #[test]
    #[cfg(windows)]
    fn pings_loopback_via_native_icmp() {
        let res = ping_host("127.0.0.1", 2);
        assert_eq!(res.loss_pct, 0);
        assert!(res.avg_ms.is_some());
        assert!(res.avg_ms.unwrap() <= 50);
    }

    #[test]
    fn selects_optimal_wg_mtu_across_network_profiles() {
        // Normal fiber: 1380 passes immediately.
        assert_eq!(select_mtu_from_probes(|_| IcmpDfProbe::Success(25)), 1380);
        // Single transient Wi-Fi drop on 1380: retry succeeds -> stays 1380.
        let mut attempts = 0u32;
        assert_eq!(
            select_mtu_from_probes(|m| {
                if m == 1380 {
                    attempts += 1;
                    if attempts == 1 {
                        IcmpDfProbe::Failed
                    } else {
                        IcmpDfProbe::Success(28)
                    }
                } else {
                    IcmpDfProbe::Failed
                }
            }),
            1380
        );
        // Restrictive PPPoE: 1380 too big, 1360 succeeds.
        assert_eq!(
            select_mtu_from_probes(|m| if m == 1380 {
                IcmpDfProbe::PacketTooBig
            } else {
                IcmpDfProbe::Success(30)
            }),
            1360
        );
        // Strict CGNAT/4G: both 1380 and 1360 too big -> 1280 safe floor.
        assert_eq!(
            select_mtu_from_probes(|m| if m > 1280 {
                IcmpDfProbe::PacketTooBig
            } else {
                IcmpDfProbe::Success(40)
            }),
            1280
        );
        // Silent DF black-hole on 1380 & 1360, 1280 succeeds -> 1280.
        assert_eq!(
            select_mtu_from_probes(|m| if m == 1280 {
                IcmpDfProbe::Success(35)
            } else {
                IcmpDfProbe::Failed
            }),
            1280
        );
        // Endpoint blocks large ICMP altogether -> safe default 1380.
        assert_eq!(select_mtu_from_probes(|_| IcmpDfProbe::Failed), 1380);
    }

    #[test]
    fn cancel_skips_probe_without_caching_and_invalidate_clears() {
        let test_host = "127.0.0.2";
        invalidate_mtu_cache();
        let cancel = AtomicBool::new(true);
        assert_eq!(
            discover_optimal_wg_mtu_cancellable(test_host, Some(&cancel)),
            DEFAULT_WG_MTU
        );
        assert_eq!(cached_wg_mtu(test_host), None);
        if let Ok(mut guard) = mtu_cache().lock() {
            guard.insert(
                test_host.to_string(),
                CachedMtu {
                    mtu: 1280,
                    probed_at: Instant::now(),
                },
            );
        }
        assert_eq!(cached_wg_mtu(test_host), Some(1280));
        invalidate_mtu_cache();
        assert_eq!(cached_wg_mtu(test_host), None);
    }

    #[test]
    #[cfg(windows)]
    fn discovers_mtu_on_loopback() {
        invalidate_mtu_cache();
        assert_eq!(discover_optimal_wg_mtu("127.0.0.1"), 1380);
        assert_eq!(cached_wg_mtu("127.0.0.1"), Some(1380));
    }
}
