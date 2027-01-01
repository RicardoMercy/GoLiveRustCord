use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROTON_DEFAULT_IPV6_ADDR: &str = "2a07:b944::2:2/128";
const DEFAULT_MTU: u16 = 1380;
const DEFAULT_KEEPALIVE: u16 = 10;
const DISCORD_DNS_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const DISCORD_DNS_STALE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
static DNS_REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizeOptions {
    pub tunnel_ipv6: bool,
    pub mtu: Option<u16>,
    pub keepalive: Option<u16>,
    /// IPs/CIDRs excluded from the tunnel via `#@ws:DisallowedIPs` (Discord Gateway/API only).
    /// NEVER exclude `*.discord.media` because Go Live streams share those IPs.
    pub disallowed_ips: Option<String>,
}

impl Default for SanitizeOptions {
    fn default() -> Self {
        Self {
            tunnel_ipv6: false,
            mtu: Some(DEFAULT_MTU),
            keepalive: Some(DEFAULT_KEEPALIVE),
            disallowed_ips: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DisallowedIpResolution {
    pub cidr_list: Option<String>,
    pub resolved_count: usize,
    pub failed_hosts: Vec<String>,
}

/// Validates and formats WireSock AllowedApps without duplicates or unsafe characters.
pub fn format_allowed_apps(paths: &[String]) -> Result<String, String> {
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    for raw in paths {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        if value.contains(['\r', '\n', ',', '\0']) {
            return Err(format!("Caminho incompatível com AllowedApps: {value}"));
        }
        let key = value.to_ascii_lowercase();
        if seen.insert(key) {
            values.push(value.to_string());
        }
    }
    if values.is_empty() {
        Ok("rustcord.exe".to_string())
    } else {
        Ok(values.join(", "))
    }
}

/// Strictly isolates AllowedApps to RustCord only (never touches Discord.exe/Vesktop.exe/Update.exe).
pub fn rustcord_allowed_apps(exe_path: Option<&Path>) -> Vec<String> {
    rustcord_allowed_apps_with_live_paths(exe_path, &[])
}

/// Builds AllowedApps for RustCord, additionally including any safe live process image paths
/// belonging to running `rustcord.exe` PIDs (e.g., `rustcord.exe.old` after an in-place auto-update
/// before restart) so WireSock keeps routing the live process seamlessly.
pub fn rustcord_allowed_apps_with_live_paths(
    exe_path: Option<&Path>,
    live_proc_paths: &[std::path::PathBuf],
) -> Vec<String> {
    let mut apps = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_unique = |s: String| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            apps.push(trimmed.to_string());
        }
    };
    if let Some(exe) = exe_path {
        let full = exe.to_string_lossy().to_string();
        let cleaned = full.trim().strip_prefix(r"\\?\").unwrap_or(full.trim());
        if !cleaned.is_empty() {
            push_unique(cleaned.to_string());
            if let Some(name) = Path::new(cleaned).file_name().and_then(|n| n.to_str()) {
                push_unique(name.to_string());
            }
        }
    }
    for proc_path in live_proc_paths {
        let raw = proc_path.to_string_lossy();
        let cleaned = raw.trim().strip_prefix(r"\\?\").unwrap_or(raw.trim());
        if cleaned.is_empty()
            || cleaned.starts_with(r"\\")
            || cleaned
                .chars()
                .any(|c| c.is_control() || c == '"' || c == ',')
        {
            continue;
        }
        let bytes = cleaned.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            continue;
        }
        if cleaned[2..].contains(':') {
            continue;
        }
        if cleaned.split(['\\', '/']).any(|seg| seg == "..") {
            continue;
        }
        let fname = Path::new(cleaned)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if fname.is_empty()
            || (!fname.to_ascii_lowercase().contains("rustcord")
                && !cleaned.to_ascii_lowercase().contains("rustcord"))
        {
            continue;
        }
        push_unique(cleaned.to_string());
        push_unique(fname.to_string());
    }
    if apps.is_empty() {
        apps.push("rustcord.exe".to_string());
    }
    apps
}

/// Returns true only when `next` contains at least one AllowedApps entry not already in `current`
/// (case-insensitive, trimmed). Avoids pointless reloads when RustCord exits or reverts to default name.
pub fn allowed_apps_has_new_entry(current: &str, next: &str) -> bool {
    let existing: BTreeSet<String> = current
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    next.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|entry| !existing.contains(&entry))
}

/// Safely appends any missing validated live RustCord process paths (e.g., an elevated
/// `rustcord.exe.old` readable only by the SYSTEM supervisor) to `#@ws:AllowedApps = ...`
/// inside an already-sanitized WireSock config. Returns `None` when nothing needs to change.
pub fn augment_config_allowed_apps(
    raw_config: &str,
    live_proc_paths: &[std::path::PathBuf],
) -> Option<String> {
    if live_proc_paths.is_empty() {
        return None;
    }
    let extra_candidates = rustcord_allowed_apps_with_live_paths(None, live_proc_paths);
    let extra_valid: Vec<String> = extra_candidates
        .into_iter()
        .filter(|e| !e.eq_ignore_ascii_case("rustcord.exe") || !live_proc_paths.is_empty())
        .collect();
    if extra_valid.is_empty() {
        return None;
    }
    let sep = if raw_config.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut changed = false;
    let mut lines: Vec<String> = raw_config
        .split('\n')
        .map(|line| {
            let stripped = line.trim_end_matches('\r');
            let lower = stripped.trim().to_ascii_lowercase();
            if is_ws_directive(&lower, "allowedapps")
                && let Some((_, current_val)) = stripped.split_once('=')
            {
                let current_trimmed = current_val.trim();
                let mut combined: Vec<String> = current_trimmed
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut seen: BTreeSet<String> =
                    combined.iter().map(|s| s.to_ascii_lowercase()).collect();
                let mut added_any = false;
                for cand in &extra_valid {
                    let key = cand.to_ascii_lowercase();
                    if seen.insert(key) {
                        combined.push(cand.clone());
                        added_any = true;
                    }
                }
                if added_any && let Ok(formatted) = format_allowed_apps(&combined) {
                    changed = true;
                    return format!("#@ws:AllowedApps = {formatted}");
                }
            }
            stripped.to_string()
        })
        .collect();
    if !changed {
        return None;
    }
    // Preserve absence of trailing newline if original had none
    let mut out = lines.join(sep);
    if raw_config.ends_with('\n') && !out.ends_with('\n') {
        out.push_str(sep);
    }
    let _ = &mut lines;
    Some(out)
}

pub fn parse_endpoint(raw: &str) -> Option<ParsedEndpoint> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("endpoint") {
            continue;
        }
        let val = v.trim();
        if let Some(rest) = val.strip_prefix('[') {
            let (host, port_part) = rest.split_once("]:")?;
            let port: u16 = port_part.trim().parse().ok()?;
            return Some(ParsedEndpoint {
                host: host.to_string(),
                port,
            });
        }
        let (host, port_str) = val.rsplit_once(':')?;
        let port: u16 = port_str.trim().parse().ok()?;
        let host = host.trim();
        if host.is_empty() {
            return None;
        }
        return Some(ParsedEndpoint {
            host: host.to_string(),
            port,
        });
    }
    None
}

pub fn parse_profile_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix('#') else {
            continue;
        };
        let rest = rest.trim();
        let rest = rest.strip_prefix('-').map(str::trim).unwrap_or(rest);
        for prefix in ["Servidor:", "Server:", "Name:", "Nome:"] {
            if rest
                .get(..prefix.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
            {
                let v = rest[prefix.len()..].trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

pub fn config_contains_dangerous_hooks(raw: &str) -> bool {
    raw.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        ["preup", "postup", "predown", "postdown", "saveconfig"]
            .iter()
            .any(|k| is_key_directive(&lower, k) || is_ws_directive(&lower, k))
    })
}

pub fn validate_wireguard_config(raw: &str) -> Result<ParsedEndpoint, String> {
    let cleaned = raw.trim_start_matches('\u{feff}');
    let mut has_interface = false;
    let mut has_peer = false;
    let mut has_private_key = false;
    let mut has_public_key = false;

    for line in cleaned.lines() {
        let t = line.trim();
        if t.eq_ignore_ascii_case("[Interface]") {
            has_interface = true;
        } else if t.eq_ignore_ascii_case("[Peer]") {
            has_peer = true;
        } else if let Some((k, v)) = t.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("PrivateKey") && !val.is_empty() {
                has_private_key = true;
            } else if key.eq_ignore_ascii_case("PublicKey") && !val.is_empty() {
                has_public_key = true;
            }
        }
    }

    if !has_interface || !has_peer {
        return Err("Arquivo .conf inválido: faltam seções [Interface] e/ou [Peer].".to_string());
    }
    if !has_private_key {
        return Err("Arquivo .conf inválido: PrivateKey ausente.".to_string());
    }
    if !has_public_key {
        return Err("Arquivo .conf inválido: PublicKey ausente.".to_string());
    }
    parse_endpoint(cleaned)
        .ok_or_else(|| "Arquivo .conf inválido: Endpoint host:porta ausente ou inválido.".to_string())
}

/// Sanitizes a WireGuard profile for WireSock split-tunneling:
/// 1. Strips PreUp/PostUp/PreDown/PostDown/SaveConfig.
/// 2. Strips DNS = ... (preserves Windows DNS).
/// 3. Places a single `#@ws:AllowedApps` and optional `#@ws:DisallowedIPs` INSIDE `[Peer]`.
/// 4. Sets MTU and PersistentKeepalive.
/// 5. Controls IPv6 (`::/0` and Proton IPv6 address) according to `opts.tunnel_ipv6`.
pub fn sanitize_wireguard_config(
    raw: &str,
    allowed_apps: &str,
    opts: &SanitizeOptions,
) -> Result<String, String> {
    validate_wireguard_config(raw)?;
    if allowed_apps.trim().is_empty() || allowed_apps.contains(['\r', '\n', '\0']) {
        return Err("AllowedApps inválido.".to_string());
    }

    let cleaned = raw.trim_start_matches('\u{feff}');
    let mut section = "";
    let mut out_lines: Vec<String> = Vec::new();
    let mut has_mtu = false;
    let mut has_keepalive = false;
    let mut has_allowed_ips = false;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        let lower = trimmed.to_ascii_lowercase();

        if is_key_directive(&lower, "allowedapps")
            || is_ws_directive(&lower, "allowedapps")
            || is_key_directive(&lower, "disallowedips")
            || is_ws_directive(&lower, "disallowedips")
        {
            continue;
        }
        if ["preup", "postup", "predown", "postdown", "saveconfig"]
            .iter()
            .any(|k| is_key_directive(&lower, k) || is_ws_directive(&lower, k))
        {
            continue;
        }
        if is_key_directive(&lower, "dns") {
            continue;
        }

        if trimmed.eq_ignore_ascii_case("[Interface]") {
            section = "interface";
            out_lines.push("[Interface]".to_string());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("[Peer]") {
            if section == "interface" && !has_mtu
                && let Some(mtu) = opts.mtu
            {
                insert_before_trailing_blanks(&mut out_lines, format!("MTU = {mtu}"));
                has_mtu = true;
            }
            section = "peer";
            out_lines.push("[Peer]".to_string());
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = "other";
            out_lines.push(raw_line.to_string());
            continue;
        }

        if section == "interface" {
            if is_key_directive(&lower, "address")
                && let Some((_, val)) = raw_line.split_once('=')
            {
                let adjusted = adjust_address_ipv6(val.trim(), opts.tunnel_ipv6);
                out_lines.push(format!("Address = {adjusted}"));
                continue;
            }
            if is_key_directive(&lower, "mtu") {
                has_mtu = true;
                if let Some(mtu) = opts.mtu {
                    out_lines.push(format!("MTU = {mtu}"));
                } else {
                    out_lines.push(raw_line.to_string());
                }
                continue;
            }
        }

        if section == "peer" {
            if is_key_directive(&lower, "allowedips") {
                has_allowed_ips = true;
                if let Some((_, val)) = raw_line.split_once('=') {
                    let adjusted = adjust_allowed_ips_ipv6(val.trim(), opts.tunnel_ipv6);
                    out_lines.push(format!("AllowedIPs = {adjusted}"));
                    continue;
                }
            }
            if is_key_directive(&lower, "persistentkeepalive") {
                has_keepalive = true;
                if let Some(ka) = opts.keepalive {
                    out_lines.push(format!("PersistentKeepalive = {ka}"));
                } else {
                    out_lines.push(raw_line.to_string());
                }
                continue;
            }
        }

        out_lines.push(raw_line.to_string());
    }

    if !has_mtu
        && let Some(mtu) = opts.mtu
        && let Some(iface_idx) = out_lines
            .iter()
            .position(|l| l.trim().eq_ignore_ascii_case("[Interface]"))
    {
        let mut iface_end = out_lines
            .iter()
            .enumerate()
            .skip(iface_idx + 1)
            .find(|(_, l)| l.trim().starts_with('['))
            .map(|(i, _)| i)
            .unwrap_or(out_lines.len());
        while iface_end > iface_idx + 1 && out_lines[iface_end - 1].trim().is_empty() {
            iface_end -= 1;
        }
        out_lines.insert(iface_end, format!("MTU = {mtu}"));
    }

    let peer_idx = out_lines
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("[Peer]"))
        .ok_or_else(|| "Seção [Peer] não encontrada.".to_string())?;
    let mut end_idx = out_lines
        .iter()
        .enumerate()
        .skip(peer_idx + 1)
        .find(|(_, l)| l.trim().starts_with('['))
        .map(|(i, _)| i)
        .unwrap_or(out_lines.len());
    while end_idx > peer_idx + 1 && out_lines[end_idx - 1].trim().is_empty() {
        end_idx -= 1;
    }

    if !has_allowed_ips {
        let ips = if opts.tunnel_ipv6 {
            "0.0.0.0/0, ::/0"
        } else {
            "0.0.0.0/0"
        };
        out_lines.insert(end_idx, format!("AllowedIPs = {ips}"));
        end_idx += 1;
    }
    if !has_keepalive
        && let Some(ka) = opts.keepalive
    {
        out_lines.insert(end_idx, format!("PersistentKeepalive = {ka}"));
        end_idx += 1;
    }

    out_lines.insert(end_idx, format!("#@ws:AllowedApps = {allowed_apps}"));
    end_idx += 1;
    if let Some(ref disallowed) = opts.disallowed_ips {
        let trimmed = disallowed.trim();
        if !trimmed.is_empty() && !trimmed.contains(['\r', '\n', '\0']) {
            out_lines.insert(end_idx, format!("#@ws:DisallowedIPs = {trimmed}"));
        }
    }

    let mut result = out_lines.join("\r\n");
    result.push_str("\r\n");
    Ok(result)
}

fn insert_before_trailing_blanks(lines: &mut Vec<String>, new_line: String) {
    let mut pos = lines.len();
    while pos > 0 && lines[pos - 1].trim().is_empty() {
        pos -= 1;
    }
    lines.insert(pos, new_line);
}

fn is_key_directive(lower_trimmed: &str, key: &str) -> bool {
    let Some(rest) = lower_trimmed.strip_prefix(key) else {
        return false;
    };
    rest.trim_start().starts_with('=')
}

fn is_ws_directive(lower_trimmed: &str, key: &str) -> bool {
    let Some(rest) = lower_trimmed.strip_prefix("#@ws:") else {
        return false;
    };
    is_key_directive(rest.trim_start(), key)
}

fn adjust_address_ipv6(val: &str, tunnel_ipv6: bool) -> String {
    let mut parts: Vec<String> = val
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if tunnel_ipv6 {
        if !parts.iter().any(|p| p.contains(':')) && parts.iter().any(|p| p.starts_with("10.2.0.")) {
            parts.push(PROTON_DEFAULT_IPV6_ADDR.to_string());
        }
    } else {
        parts.retain(|p| !p.contains(':'));
    }
    if parts.is_empty() {
        val.to_string()
    } else {
        parts.join(", ")
    }
}

fn adjust_allowed_ips_ipv6(val: &str, tunnel_ipv6: bool) -> String {
    let mut parts: Vec<String> = val
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if tunnel_ipv6 {
        if !parts.iter().any(|p| p.contains(':')) {
            parts.push("::/0".to_string());
        }
    } else {
        parts.retain(|p| !p.contains(':'));
    }
    if parts.is_empty() {
        "0.0.0.0/0".to_string()
    } else {
        parts.join(", ")
    }
}

pub fn config_fingerprint(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    let d = hasher.finalize();
    d[..8].iter().map(|b| format!("{b:02x}")).collect()
}

struct CachedDiscordDns {
    resolved_at: Instant,
    res: DisallowedIpResolution,
}

fn discord_dns_cache() -> &'static Mutex<HashMap<bool, CachedDiscordDns>> {
    static CACHE: OnceLock<Mutex<HashMap<bool, CachedDiscordDns>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn invalidate_discord_dns_cache() {
    if let Ok(mut g) = discord_dns_cache().lock() {
        g.clear();
    }
}

pub fn prewarm_discord_dns_cache(include_ipv6: bool) {
    std::thread::spawn(move || {
        crate::win32::set_current_thread_below_normal();
        let _ = resolve_discord_disallowed_ips_detailed(include_ipv6, true);
    });
}

pub fn resolve_discord_disallowed_ips_detailed(
    include_ipv6: bool,
    include_gateway: bool,
) -> DisallowedIpResolution {
    if !include_gateway {
        return DisallowedIpResolution {
            cidr_list: None,
            resolved_count: 0,
            failed_hosts: Vec::new(),
        };
    }
    let stale_hit = if let Ok(g) = discord_dns_cache().lock()
        && let Some(hit) = g.get(&include_ipv6)
    {
        let age = hit.resolved_at.elapsed();
        if age < DISCORD_DNS_CACHE_TTL {
            return hit.res.clone();
        }
        if age < DISCORD_DNS_STALE_TTL {
            Some(hit.res.clone())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(cached) = stale_hit {
        if DNS_REFRESH_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            std::thread::spawn(move || {
                crate::win32::set_current_thread_below_normal();
                let _ = resolve_discord_dns_live(include_ipv6);
                DNS_REFRESH_IN_FLIGHT.store(false, Ordering::Release);
            });
        }
        return cached;
    }

    resolve_discord_dns_live(include_ipv6)
}

fn resolve_discord_dns_live(include_ipv6: bool) -> DisallowedIpResolution {
    let mut cidrs = BTreeSet::new();
    for fallback in [
        "162.159.130.234/32",
        "162.159.133.234/32",
        "162.159.134.234/32",
        "162.159.135.234/32",
        "162.159.136.234/32",
        "35.186.224.24/32",
    ] {
        cidrs.insert(fallback.to_string());
    }
    let hosts = [
        "gateway.discord.gg",
        "gateway-us-east1-b.discord.gg",
        "gateway-us-east1-c.discord.gg",
        "gateway-us-east1-d.discord.gg",
        "discord.com",
        "cdn.discordapp.com",
    ];
    let handles: Vec<_> = hosts
        .into_iter()
        .map(|host| {
            std::thread::spawn(move || {
                let mut found = Vec::new();
                if let Ok(addrs) = (host, 443).to_socket_addrs() {
                    for addr in addrs {
                        match addr.ip() {
                            IpAddr::V4(v4) => found.push(format!("{v4}/32")),
                            IpAddr::V6(v6) if include_ipv6 => found.push(format!("{v6}/128")),
                            IpAddr::V6(_) => {}
                        }
                    }
                }
                (host, found)
            })
        })
        .collect();

    let mut resolved_count = 0usize;
    let mut failed_hosts = Vec::new();
    for h in handles {
        if let Ok((host, found)) = h.join() {
            if !found.is_empty() {
                resolved_count += 1;
                for c in found {
                    cidrs.insert(c);
                }
            } else {
                failed_hosts.push(host.to_string());
            }
        }
    }

    let cidr_list = if cidrs.is_empty() {
        None
    } else {
        Some(cidrs.into_iter().collect::<Vec<_>>().join(", "))
    };
    let res = DisallowedIpResolution {
        cidr_list,
        resolved_count,
        failed_hosts,
    };
    if resolved_count > 0
        && let Ok(mut g) = discord_dns_cache().lock()
    {
        g.insert(
            include_ipv6,
            CachedDiscordDns {
                resolved_at: Instant::now(),
                res: res.clone(),
            },
        );
    }
    res
}

/// Merges extra IPv4 `/32` bypass entries (e.g. detected Discord voice server IP)
/// into `#@ws:DisallowedIPs` without duplicates.
pub fn merge_disallowed_ips(
    base: Option<String>,
    extra_ipv4: &[std::net::Ipv4Addr],
) -> Option<String> {
    let mut entries: Vec<String> = base
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    for ip in extra_ipv4 {
        let cidr = format!("{ip}/32");
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(&cidr)) {
            entries.push(cidr);
        }
    }
    if entries.is_empty() {
        None
    } else {
        Some(entries.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONF: &str = "\
# Comentario
[Interface]
PrivateKey = PRIVKEY=
Address = 10.2.0.2/32
DNS = 10.2.0.1, 2a07:b944::2:1
PostUp = calc.exe
#@ws:AllowedApps = Discord.exe

[Peer]
PublicKey = PUBKEY=
AllowedIPs = 0.0.0.0/0
Endpoint = 195.86.56.193:51820
AllowedApps = DiscordCanary.exe
";

    #[test]
    fn puts_single_allowed_apps_inside_peer_and_strips_dns_and_hooks() {
        let out = sanitize_wireguard_config(
            SAMPLE_CONF,
            r"C:\Users\u\AppData\Local\Programs\RustCord\rustcord.exe, rustcord.exe",
            &SanitizeOptions {
                tunnel_ipv6: true,
                mtu: Some(1380),
                keepalive: Some(10),
                disallowed_ips: Some("162.159.133.234/32".to_string()),
            },
        )
        .unwrap();

        assert!(!out.contains("DNS ="));
        assert!(!out.contains("PostUp"));
        assert!(!config_contains_dangerous_hooks(&out));
        assert!(!out.contains("Discord.exe"));
        assert!(!out.contains("DiscordCanary.exe"));
        assert_eq!(out.matches("AllowedApps").count(), 1);
        assert_eq!(out.matches("DisallowedIPs").count(), 1);
        assert!(out.contains("#@ws:DisallowedIPs = 162.159.133.234/32"));
        assert!(out.contains("Address = 10.2.0.2/32, 2a07:b944::2:2/128"));
        assert!(out.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(out.contains("MTU = 1380"));
        assert!(out.contains("PersistentKeepalive = 10"));

        let peer_pos = out.find("[Peer]").unwrap();
        let ws_pos = out.find("#@ws:AllowedApps = ").unwrap();
        let dis_pos = out.find("#@ws:DisallowedIPs = ").unwrap();
        assert!(ws_pos > peer_pos);
        assert!(dis_pos > peer_pos);
    }

    #[test]
    fn removes_ipv6_when_disabled() {
        let ipv6_conf = "[Interface]\nPrivateKey = A=\nAddress = 10.2.0.2/32, 2a07:b944::2:2/128\n[Peer]\nPublicKey = B=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 170.23.224.141:51820\nDisallowedIPs = 1.2.3.4/32\n";
        let out = sanitize_wireguard_config(
            ipv6_conf,
            "rustcord.exe",
            &SanitizeOptions {
                tunnel_ipv6: false,
                mtu: Some(1380),
                keepalive: Some(10),
                disallowed_ips: None,
            },
        )
        .unwrap();
        assert!(out.contains("Address = 10.2.0.2/32\r\n"));
        assert!(out.contains("AllowedIPs = 0.0.0.0/0\r\n"));
        assert!(!out.contains("::/0"));
        assert!(!out.contains("2a07:b944"));
        assert!(!out.contains("DisallowedIPs"));
    }

    #[test]
    fn formats_allowed_apps_without_duplicates_or_commas() {
        let apps = vec![
            r"C:\Apps\RustCord\rustcord.exe".to_string(),
            "rustcord.exe".to_string(),
            "RUSTCORD.EXE".to_string(),
        ];
        assert_eq!(
            format_allowed_apps(&apps).unwrap(),
            r"C:\Apps\RustCord\rustcord.exe, rustcord.exe"
        );
        assert!(format_allowed_apps(&["bad,path.exe".to_string()]).is_err());
    }

    #[test]
    fn merges_extra_voice_ips_into_disallowed_ips_without_duplicates() {
        let base = Some("162.159.133.234/32, 35.186.224.24/32".to_string());
        let extra = [
            std::net::Ipv4Addr::new(104, 29, 153, 89),
            std::net::Ipv4Addr::new(162, 159, 133, 234),
        ];
        assert_eq!(
            merge_disallowed_ips(base, &extra),
            Some("162.159.133.234/32, 35.186.224.24/32, 104.29.153.89/32".to_string())
        );
        assert_eq!(merge_disallowed_ips(None, &[]), None);
        assert_eq!(
            merge_disallowed_ips(None, &[std::net::Ipv4Addr::new(104, 29, 153, 89)]),
            Some("104.29.153.89/32".to_string())
        );
    }

    #[test]
    fn parses_ipv4_and_ipv6_endpoints() {
        assert_eq!(
            parse_endpoint("Endpoint = 195.86.56.193:51820"),
            Some(ParsedEndpoint {
                host: "195.86.56.193".to_string(),
                port: 51820
            })
        );
        assert_eq!(
            parse_endpoint("Endpoint = [2001:db8::1]:51820"),
            Some(ParsedEndpoint {
                host: "2001:db8::1".to_string(),
                port: 51820
            })
        );
    }

    #[test]
    fn handles_utf8_comments_and_peer_before_interface() {
        let raw = "# Conexão São Paulo\n# 🇧🇷 Brasil\n# Servidor: São Paulo #1\n[Peer]\nPublicKey = PUB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n\n[Interface]\nPrivateKey = PRIV=\nAddress = 10.2.0.2/32\n";
        assert_eq!(parse_profile_name(raw).as_deref(), Some("São Paulo #1"));
        let out = sanitize_wireguard_config(
            raw,
            "rustcord.exe",
            &SanitizeOptions {
                tunnel_ipv6: false,
                mtu: Some(1360),
                keepalive: Some(10),
                disallowed_ips: None,
            },
        )
        .unwrap();
        let iface_pos = out.find("[Interface]").unwrap();
        let mtu_pos = out.find("MTU = 1360").unwrap();
        assert!(mtu_pos > iface_pos);
    }

    #[test]
    fn allowed_apps_includes_renamed_live_rustcord_image_and_filters_unsafe() {
        let install = Path::new(r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe");
        let live = vec![
            std::path::PathBuf::from(
                r"\\?\C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe.old",
            ),
            // duplicate differing only by case/prefix
            std::path::PathBuf::from(
                r"C:\Users\TestUser\AppData\Local\Programs\RustCord\RUSTCORD.EXE.OLD",
            ),
            // non-RustCord recycled PID path (must be ignored)
            std::path::PathBuf::from(r"C:\Windows\System32\notepad.exe"),
            // comma injection (must be ignored)
            std::path::PathBuf::from(
                r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord,bad.exe",
            ),
        ];
        let apps = rustcord_allowed_apps_with_live_paths(Some(install), &live);
        assert_eq!(
            apps,
            vec![
                r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe",
                "rustcord.exe",
                r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe.old",
                "rustcord.exe.old",
            ]
        );
        let formatted = format_allowed_apps(&apps).unwrap();
        assert_eq!(
            formatted,
            r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe, rustcord.exe, C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe.old, rustcord.exe.old"
        );
    }

    #[test]
    fn allowed_apps_has_new_entry_only_triggers_on_additions() {
        assert!(!allowed_apps_has_new_entry(
            r"C:\Apps\rustcord.exe, rustcord.exe",
            r"rustcord.exe, C:\APPS\RUSTCORD.EXE"
        ));
        assert!(!allowed_apps_has_new_entry(
            r"C:\Apps\rustcord.exe, rustcord.exe, C:\Apps\rustcord.exe.old, rustcord.exe.old",
            r"C:\Apps\rustcord.exe, rustcord.exe"
        ));
        assert!(allowed_apps_has_new_entry(
            r"C:\Apps\rustcord.exe, rustcord.exe",
            r"C:\Apps\rustcord.exe, rustcord.exe, C:\Apps\rustcord.exe.old, rustcord.exe.old"
        ));
    }

    #[test]
    fn augment_config_allowed_apps_appends_missing_renamed_path_and_noops_when_present() {
        let base = "[Interface]\r\nPrivateKey = A=\r\nAddress = 10.2.0.2/32\r\n\r\n[Peer]\r\nPublicKey = B=\r\nAllowedIPs = 0.0.0.0/0\r\nEndpoint = 1.2.3.4:51820\r\n#@ws:AllowedApps = C:\\Apps\\RustCord\\rustcord.exe, rustcord.exe\r\n";
        let renamed = vec![
            std::path::PathBuf::from(r"\\?\C:\Apps\RustCord\rustcord.exe.old"),
            std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"),
        ];
        let updated = augment_config_allowed_apps(base, &renamed).expect("should append .old");
        assert!(updated.contains(
            "#@ws:AllowedApps = C:\\Apps\\RustCord\\rustcord.exe, rustcord.exe, C:\\Apps\\RustCord\\rustcord.exe.old, rustcord.exe.old\r\n"
        ));
        assert!(!updated.contains("cmd.exe"));
        // Second pass with same live path is a strict no-op
        assert!(augment_config_allowed_apps(&updated, &renamed).is_none());
    }
}
