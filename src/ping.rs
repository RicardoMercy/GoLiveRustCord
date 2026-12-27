use crate::win32;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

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
}
