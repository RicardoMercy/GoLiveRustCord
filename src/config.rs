use crate::wg_sanitize::{parse_endpoint, parse_profile_name, validate_wireguard_config};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EconomyMode {
    Off,
    OnVideoFlow,
    OnWatchConnected,
    FixedTimer,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub selected_route_id: String,
    pub tunnel_ipv6: bool,
    pub restart_rustcord_on_activate: bool,
    pub economy_mode: EconomyMode,
    pub economy_delay_secs: u32,
    pub fixed_timer_secs: u32,
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_true")]
    pub auto_activate_on_block: bool,
    pub manual_rustcord_path: Option<String>,
    pub hotkey_enabled: bool,
    #[serde(default = "default_hotkey_shortcut")]
    pub hotkey_shortcut: String,
    pub avoided_key_hashes: Vec<String>,
    pub device_seed: Option<u64>,
    pub prefer_exclusive_route: bool,
    pub keep_gateway_direct: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Automatic route switch (0 extra UAC) on 5000ms ping / voice disconnect loop / handshake failure / stall.
    #[serde(default = "default_true")]
    pub auto_failover_on_instability: bool,
    /// Mirrored to Windows HKCU\...\Run by autostart module.
    #[serde(default)]
    pub start_with_windows: bool,
    /// Automatically check GitHub Releases for updates when opening the app (max once per 12h).
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Last automatic update check timestamp (RFC 3339 UTC).
    #[serde(default)]
    pub last_update_check_utc: Option<String>,
}

fn default_mtu() -> u16 {
    1380
}

fn default_true() -> bool {
    true
}

fn default_hotkey_shortcut() -> String {
    crate::hotkey::DEFAULT_HOTKEY.to_string()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            selected_route_id: "auto".to_string(),
            tunnel_ipv6: false,
            restart_rustcord_on_activate: false,
            economy_mode: EconomyMode::OnVideoFlow,
            economy_delay_secs: 5,
            fixed_timer_secs: 25,
            minimize_to_tray_on_close: true,
            auto_activate_on_block: true,
            manual_rustcord_path: None,
            hotkey_enabled: true,
            hotkey_shortcut: default_hotkey_shortcut(),
            avoided_key_hashes: Vec::new(),
            device_seed: None,
            prefer_exclusive_route: true,
            keep_gateway_direct: true,
            mtu: default_mtu(),
            auto_failover_on_instability: true,
            start_with_windows: false,
            auto_check_updates: true,
            last_update_check_utc: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteSource {
    Builtin,
    ExistingGoLive,
    CustomFile,
}

impl RouteSource {
    pub fn badge(&self) -> &'static str {
        match self {
            RouteSource::Builtin => "Zero Conta",
            RouteSource::ExistingGoLive => "GoLiveBypass",
            RouteSource::CustomFile => "Arquivo .conf",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RouteProfile {
    pub id: String,
    pub name: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub source: RouteSource,
    pub raw_config: String,
    pub key_hash: String,
    pub key_label: String,
    pub is_shared_key: bool,
    pub fallback_only: bool,
    pub ping_ms: Option<u32>,
    pub ping_tested: bool,
    pub last_loss_pct: Option<u32>,
}

impl RouteProfile {
    pub fn endpoint_display(&self) -> String {
        format!("{}:{}", self.endpoint_host, self.endpoint_port)
    }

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

pub fn resolve_data_dir_with_override(override_dir: Option<&str>) -> PathBuf {
    if let Some(raw) = override_dir {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !trimmed.contains('"') {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_absolute() {
                return candidate;
            }
        }
    }
    let base = std::env::var("LOCALAPPDATA")
        .or_else(|_| std::env::var("APPDATA"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("GoLiveBypass-RustCord")
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    let override_dir = crate::win32::read_registry_sz(
        windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
        r"Software\GoLiveRustCord",
        "DataDir",
    );
    #[cfg(not(windows))]
    let override_dir: Option<String> = None;

    let dir = resolve_data_dir_with_override(override_dir.as_deref());
    let _ = fs::create_dir_all(&dir);
    let _ = fs::create_dir_all(dir.join("rotas"));
    let _ = fs::create_dir_all(dir.join("logs"));
    dir
}

pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

pub fn wiresock_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("wiresock-rustcord.conf")
}

pub fn stop_flag_path(data_dir: &Path) -> PathBuf {
    data_dir.join("wiresock-stop.flag")
}

pub fn cmd_flag_path(data_dir: &Path) -> PathBuf {
    data_dir.join("wiresock-cmd.flag")
}

pub fn runtime_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("wiresock-runtime.log")
}

pub fn custom_routes_dir(data_dir: &Path) -> PathBuf {
    let dir = data_dir.join("rotas");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn load_settings(data_dir: &Path) -> AppSettings {
    let path = settings_path(data_dir);
    let mut settings = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AppSettings>(&raw).ok())
        .unwrap_or_default();
    // Enforce safe defaults for options simplified out of the UI
    let mut enforced = false;
    if !settings.keep_gateway_direct {
        settings.keep_gateway_direct = true;
        enforced = true;
    }
    if settings.tunnel_ipv6 {
        settings.tunnel_ipv6 = false;
        enforced = true;
    }
    if settings.restart_rustcord_on_activate {
        settings.restart_rustcord_on_activate = false;
        enforced = true;
    }
    if enforced {
        let _ = save_settings(data_dir, &settings);
    }
    if !(1200..=1420).contains(&settings.mtu) {
        settings.mtu = default_mtu();
    }
    settings.hotkey_shortcut = crate::hotkey::normalize_shortcut(&settings.hotkey_shortcut);
    // Always mirror actual Windows Registry state
    settings.start_with_windows = crate::autostart::is_enabled();
    settings
}

pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> Result<(), String> {
    use std::io::Write;
    let path = settings_path(data_dir);
    let tmp = data_dir.join(format!("settings.json.tmp.{}", std::process::id()));
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Falha ao serializar settings.json: {e}"))?;
    let mut f = fs::File::create(&tmp)
        .map_err(|e| format!("Falha ao criar settings.json.tmp: {e}"))?;
    f.write_all(json.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("Falha ao gravar settings.json.tmp: {e}")
        })?;
    drop(f);
    if let Err(e) = fs::rename(&tmp, &path) {
        // Windows rename onto existing file can fail in rare AV lock cases; fallback cleanly.
        let _ = fs::copy(&tmp, &path).map_err(|_| format!("Falha ao salvar settings.json: {e}"))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn ensure_device_seed(data_dir: &Path, settings: &mut AppSettings) {
    if settings.device_seed.is_none() {
        settings.device_seed = Some(generate_device_seed());
        let _ = save_settings(data_dir, settings);
    }
}

pub fn effective_device_seed(settings: &AppSettings) -> u64 {
    settings
        .device_seed
        .unwrap_or_else(deterministic_device_seed)
}

fn deterministic_device_seed() -> u64 {
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(format!("{host}|{domain}|{user}").as_bytes());
    let d = hasher.finalize();
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

fn generate_device_seed() -> u64 {
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(format!("{host}|{domain}|{user}|{nanos}|{pid}").as_bytes());
    let d = hasher.finalize();
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

pub fn extract_private_key(raw: &str) -> String {
    raw.lines()
        .find_map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                return None;
            }
            let (k, v) = trimmed.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("PrivateKey") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

pub fn private_key_hash(priv_key: &str) -> String {
    let trimmed = priv_key.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    hasher.update(trimmed.as_bytes());
    let d = hasher.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

pub fn build_builtin_key_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut next_idx = 1usize;
    for (_, _, priv_key, _, _, _, _) in builtin_zero_conta_specs() {
        let h = private_key_hash(priv_key);
        if !h.is_empty() && !map.contains_key(&h) {
            map.insert(h, format!("Chave #{next_idx}"));
            next_idx += 1;
        }
    }
    map
}

fn classify_key(raw: &str, builtin_keys: &HashMap<String, String>) -> (String, String, bool) {
    let hash = private_key_hash(&extract_private_key(raw));
    if let Some(shared_label) = builtin_keys.get(&hash) {
        (hash, shared_label.clone(), true)
    } else {
        (hash, "Exclusiva".to_string(), false)
    }
}

pub fn load_all_routes(data_dir: &Path) -> Vec<RouteProfile> {
    let mut routes = Vec::new();
    let mut seen_fingerprints = HashSet::new();
    let builtin_keys = build_builtin_key_map();

    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let upstream_conf = PathBuf::from(&local)
            .join("GoLiveBypass")
            .join("wireguard.conf");
        if upstream_conf.is_file() {
            if let Ok(raw) = fs::read_to_string(&upstream_conf) {
                if let Ok(ep) = validate_wireguard_config(&raw) {
                    let parsed_name = parse_profile_name(&raw)
                        .unwrap_or_else(|| format!("Proton/GUI atual ({})", ep.host));
                    let (key_hash, key_label, is_shared_key) = classify_key(&raw, &builtin_keys);
                    let key = dedupe_key(&key_hash, &ep.host, ep.port);
                    if seen_fingerprints.insert(key) {
                        routes.push(RouteProfile {
                            id: "upstream:wireguard.conf".to_string(),
                            name: format!("{parsed_name} (Proton/GUI atual)"),
                            endpoint_host: ep.host,
                            endpoint_port: ep.port,
                            source: RouteSource::ExistingGoLive,
                            raw_config: raw,
                            key_hash,
                            key_label,
                            is_shared_key,
                            fallback_only: false,
                            ping_ms: None,
                            ping_tested: false,
                            last_loss_pct: None,
                        });
                    }
                }
            }
        }
    }

    let custom_dir = custom_routes_dir(data_dir);
    if let Ok(entries) = fs::read_dir(&custom_dir) {
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("conf"))
                        .unwrap_or(false)
            })
            .collect();
        files.sort();
        for file in files {
            if let Ok(raw) = fs::read_to_string(&file) {
                if let Ok(ep) = validate_wireguard_config(&raw) {
                    let fname = file
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("custom.conf")
                        .to_string();
                    let stem = file
                        .file_stem()
                        .and_then(|n| n.to_str())
                        .unwrap_or("custom")
                        .to_string();
                    let name = parse_profile_name(&raw).unwrap_or(stem);
                    let (key_hash, key_label, is_shared_key) = classify_key(&raw, &builtin_keys);
                    let key = dedupe_key(&key_hash, &ep.host, ep.port);
                    if seen_fingerprints.insert(key) {
                        routes.push(RouteProfile {
                            id: format!("custom:{fname}"),
                            name,
                            endpoint_host: ep.host,
                            endpoint_port: ep.port,
                            source: RouteSource::CustomFile,
                            raw_config: raw,
                            key_hash,
                            key_label,
                            is_shared_key,
                            fallback_only: false,
                            ping_ms: None,
                            ping_tested: false,
                            last_loss_pct: None,
                        });
                    }
                }
            }
        }
    }

    for (id, name, priv_key, pub_key, endpoint, ipv6_supported, fallback_only) in
        builtin_zero_conta_specs()
    {
        let (addr, allowed) = if *ipv6_supported {
            ("10.2.0.2/32, 2a07:b944::2:2/128", "0.0.0.0/0, ::/0")
        } else {
            ("10.2.0.2/32", "0.0.0.0/0")
        };
        let raw = format!(
            "# GoLiveRustCord - Zero Conta\n# Servidor: {name}\n\n[Interface]\nPrivateKey = {priv_key}\nAddress = {addr}\nMTU = 1380\n\n[Peer]\nPublicKey = {pub_key}\nAllowedIPs = {allowed}\nEndpoint = {endpoint}\nPersistentKeepalive = 10\n"
        );
        if let Some(ep) = parse_endpoint(&raw) {
            let (key_hash, key_label, is_shared_key) = classify_key(&raw, &builtin_keys);
            let key = dedupe_key(&key_hash, &ep.host, ep.port);
            if seen_fingerprints.insert(key) {
                routes.push(RouteProfile {
                    id: id.to_string(),
                    name: name.to_string(),
                    endpoint_host: ep.host,
                    endpoint_port: ep.port,
                    source: RouteSource::Builtin,
                    raw_config: raw,
                    key_hash,
                    key_label,
                    is_shared_key,
                    fallback_only: *fallback_only,
                    ping_ms: None,
                    ping_tested: false,
                    last_loss_pct: None,
                });
            }
        }
    }

    routes
}

fn dedupe_key(key_hash: &str, host: &str, port: u16) -> String {
    format!("{host}:{port}:{key_hash}").to_ascii_lowercase()
}

fn builtin_zero_conta_specs() -> &'static [(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    bool,
    bool,
)] {
    &[
        (
            "zc:us-free-121",
            "EUA Nova York · US-FREE#121 (Principal)",
            "cN+v0kMLde9aBjov5BMQ5rJDqjTHAzBazZkrGPdeT1k=",
            "MSijg4vzeYXFltBAChuWBWlsCj/nHu0/UwiLPBeRn3I=",
            "195.86.56.193:51820",
            false,
            false,
        ),
        (
            "zc:us-free-134-c",
            "EUA Nova York · US-FREE#134 (Reserva C)",
            "aAM3b8caPAR3H9q3PPdd29Ro7MiHiwxM47KAa3kVMVM=",
            "dmLneQlg7RcqifSS3aHA4VGMVbSf4eTdxi5QfIoF1z4=",
            "194.180.34.4:51820",
            false,
            false,
        ),
        (
            "zc:us-free-134-a",
            "EUA Nova York · US-FREE#134 (Chave A)",
            "mO0qmHXiluI1sqptpr7EdcjSoodjTUpC5BJcRYcoK1o=",
            "dmLneQlg7RcqifSS3aHA4VGMVbSf4eTdxi5QfIoF1z4=",
            "194.180.34.4:51820",
            false,
            false,
        ),
        (
            "zc:us-free-138-a",
            "EUA Nova York · US-FREE#138 (Chave A)",
            "UEW/AMfDeouRRwaGKHtz+WdwtQgSAAEYX1UwwsekDlc=",
            "6ZjXjsAFfUYg0j3YadtfiBr9EZtiuZeqhD5zTP/VsT4=",
            "194.180.34.9:51820",
            false,
            false,
        ),
        (
            "zc:us-free-138-b",
            "EUA Nova York · US-FREE#138 (Chave B)",
            "yJD+2D+cokorhtHzP1MF8sd16Sv5/4htjGSWKGEN9lk=",
            "6ZjXjsAFfUYg0j3YadtfiBr9EZtiuZeqhD5zTP/VsT4=",
            "194.180.34.9:51820",
            false,
            false,
        ),
        (
            "zc:mx-free-16",
            "México · MX-FREE#16 (Reserva lenta)",
            "sLPBSsrhzoqZSOY/XxAzGAy5F+sQKQIIE3WoxG8buWM=",
            "mkI+cC9ggzfMdZy1cl3Fl01gPJJxsLXjshXAN8EedQ8=",
            "84.20.27.53:51820",
            false,
            true,
        ),
        (
            "zc:us-free-90-a",
            "EUA Costa Oeste · US-FREE#90 (Chave A · ~200ms)",
            "mO0qmHXiluI1sqptpr7EdcjSoodjTUpC5BJcRYcoK1o=",
            "TaxwFJ2ajJdHlowb91UhfBxl60lsjBicCxC+dE2wDEE=",
            "149.22.84.154:51820",
            false,
            true,
        ),
        (
            "zc:us-free-90-b",
            "EUA Costa Oeste · US-FREE#90 (Chave B · ~200ms)",
            "yJD+2D+cokorhtHzP1MF8sd16Sv5/4htjGSWKGEN9lk=",
            "TaxwFJ2ajJdHlowb91UhfBxl60lsjBicCxC+dE2wDEE=",
            "149.22.84.154:51820",
            false,
            true,
        ),
    ]
}

const NEAR_FAST_WINDOW_MS: u32 = 45;

fn unique_key_representatives<'a>(routes: &[&'a RouteProfile]) -> Vec<&'a RouteProfile> {
    unique_key_representatives_with_cooldown(routes, &[])
}

fn unique_key_representatives_with_cooldown<'a>(
    routes: &[&'a RouteProfile],
    cooldown_ids: &[String],
) -> Vec<&'a RouteProfile> {
    let mut by_key: HashMap<String, &'a RouteProfile> = HashMap::new();
    for &r in routes {
        let map_key = if r.key_hash.is_empty() {
            format!("id:{}", r.id)
        } else {
            r.key_hash.to_ascii_lowercase()
        };
        let rank = |p: &'a RouteProfile| {
            let cooling = cooldown_ids.iter().any(|c| c == &p.id) as u8;
            (cooling, route_rank_tuple(p))
        };
        match by_key.get(&map_key) {
            None => {
                by_key.insert(map_key, r);
            }
            Some(&existing) => {
                if rank(r) < rank(existing) {
                    by_key.insert(map_key, r);
                }
            }
        }
    }
    let mut out: Vec<&'a RouteProfile> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        a.is_shared_key
            .cmp(&b.is_shared_key)
            .then_with(|| a.key_label.cmp(&b.key_label))
            .then_with(|| a.key_hash.cmp(&b.key_hash))
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn route_rank_tuple(r: &RouteProfile) -> (u8, u32, u32, &str) {
    let health_tier = if r.ping_ms.is_some() {
        0
    } else if !r.ping_tested {
        1
    } else {
        2
    };
    (
        health_tier,
        r.last_loss_pct.unwrap_or(100),
        r.ping_ms.unwrap_or(9999),
        r.id.as_str(),
    )
}

pub fn resolve_selected_route<'a>(
    routes: &'a [RouteProfile],
    settings: &AppSettings,
) -> Option<&'a RouteProfile> {
    resolve_selected_route_with_cooldown(routes, settings, &[])
}

pub fn resolve_selected_route_with_cooldown<'a>(
    routes: &'a [RouteProfile],
    settings: &AppSettings,
    cooldown_ids: &[String],
) -> Option<&'a RouteProfile> {
    if routes.is_empty() {
        return None;
    }
    if settings.selected_route_id != "auto" {
        if let Some(found) = routes.iter().find(|r| r.id == settings.selected_route_id) {
            return Some(found);
        }
    }

    let non_avoided: Vec<&RouteProfile> = routes
        .iter()
        .filter(|r| !r.is_avoided(&settings.avoided_key_hashes))
        .collect();
    let pool_after_avoid = if non_avoided.is_empty() {
        routes.iter().collect::<Vec<_>>()
    } else {
        non_avoided
    };

    let not_cooling: Vec<&RouteProfile> = pool_after_avoid
        .iter()
        .copied()
        .filter(|r| !cooldown_ids.iter().any(|c| c == &r.id))
        .collect();
    let pool_after_cool = if not_cooling.is_empty() {
        pool_after_avoid
    } else {
        not_cooling
    };

    let healthy: Vec<&RouteProfile> = pool_after_cool
        .iter()
        .copied()
        .filter(|r| !r.ping_tested || r.ping_ms.is_some())
        .collect();
    let base_candidates = if healthy.is_empty() {
        pool_after_cool
    } else {
        healthy
    };

    let primary: Vec<&RouteProfile> = base_candidates
        .iter()
        .copied()
        .filter(|r| !r.fallback_only)
        .collect();
    let candidates = if primary.is_empty() {
        base_candidates
    } else {
        primary
    };

    if settings.prefer_exclusive_route {
        let exclusives: Vec<&RouteProfile> = candidates
            .iter()
            .copied()
            .filter(|r| !r.is_shared_key)
            .collect();
        if !exclusives.is_empty() {
            return exclusives.into_iter().min_by_key(|r| route_rank_tuple(r));
        }
    }

    let reps = unique_key_representatives(&candidates);
    if reps.is_empty() {
        return routes.first();
    }

    let online: Vec<&RouteProfile> = reps.iter().copied().filter(|r| r.ping_ms.is_some()).collect();
    let spread_pool: Vec<&RouteProfile> = if !online.is_empty() {
        let min_loss = online
            .iter()
            .map(|r| r.last_loss_pct.unwrap_or(100))
            .min()
            .unwrap_or(0);
        let best_loss: Vec<&RouteProfile> = online
            .into_iter()
            .filter(|r| r.last_loss_pct.unwrap_or(100) == min_loss)
            .collect();
        let min_ping = best_loss
            .iter()
            .map(|r| r.ping_ms.unwrap_or(9999))
            .min()
            .unwrap_or(0);
        best_loss
            .into_iter()
            .filter(|r| r.ping_ms.unwrap_or(9999) <= min_ping.saturating_add(NEAR_FAST_WINDOW_MS))
            .collect()
    } else {
        reps
    };

    let seed = effective_device_seed(settings);
    let idx = (seed as usize) % spread_pool.len();
    Some(spread_pool[idx])
}

pub fn pick_next_route_with_cooldown<'a>(
    routes: &'a [RouteProfile],
    current_key_hash: &str,
    avoided_key_hashes: &[String],
    cooldown_ids: &[String],
) -> Option<&'a RouteProfile> {
    if routes.is_empty() {
        return None;
    }
    let current_host = routes
        .iter()
        .find(|r| r.key_hash.eq_ignore_ascii_case(current_key_hash))
        .map(|r| r.endpoint_host.as_str())
        .unwrap_or("");
    let all_refs: Vec<&RouteProfile> = routes.iter().collect();
    let healthy_refs: Vec<&RouteProfile> = all_refs
        .iter()
        .copied()
        .filter(|r| !r.ping_tested || r.ping_ms.is_some())
        .collect();
    let base = if healthy_refs.is_empty() {
        all_refs
    } else {
        healthy_refs
    };

    let reps = unique_key_representatives_with_cooldown(&base, cooldown_ids);
    if reps.is_empty() {
        return None;
    }

    let start = reps
        .iter()
        .position(|r| r.key_hash.eq_ignore_ascii_case(current_key_hash))
        .map(|i| (i + 1) % reps.len())
        .unwrap_or(0);

    for allow_cooldown in [false, true] {
        for allow_fallback in [false, true] {
            for require_different_host in [true, false] {
                for offset in 0..reps.len() {
                    let candidate = reps[(start + offset) % reps.len()];
                    if candidate.key_hash.eq_ignore_ascii_case(current_key_hash) {
                        continue;
                    }
                    if candidate.is_avoided(avoided_key_hashes) {
                        continue;
                    }
                    if !allow_cooldown && cooldown_ids.iter().any(|c| c == &candidate.id) {
                        continue;
                    }
                    if !allow_fallback && candidate.fallback_only {
                        continue;
                    }
                    if require_different_host
                        && !current_host.is_empty()
                        && candidate.endpoint_host.eq_ignore_ascii_case(current_host)
                    {
                        continue;
                    }
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn import_custom_conf(data_dir: &Path, src: &Path) -> Result<(String, String), String> {
    let raw = fs::read_to_string(src)
        .map_err(|e| format!("Não consegui ler o arquivo .conf: {e}"))?;
    let ep = validate_wireguard_config(&raw)?;
    let orig_name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Nome de arquivo inválido.".to_string())?;
    let stem = Path::new(orig_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("custom")
        .trim();
    let safe_stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let fname = if safe_stem.is_empty() {
        "custom.conf".to_string()
    } else {
        format!("{safe_stem}.conf")
    };
    let dest = custom_routes_dir(data_dir).join(&fname);
    fs::write(&dest, raw.as_bytes())
        .map_err(|e| format!("Não consegui copiar o .conf para rotas/: {e}"))?;
    let kh = private_key_hash(&extract_private_key(&raw));
    let dk = dedupe_key(&kh, &ep.host, ep.port);
    Ok((format!("custom:{fname}"), dk))
}

pub fn route_dedupe_key(r: &RouteProfile) -> String {
    dedupe_key(&r.key_hash, &r.endpoint_host, r.endpoint_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_route(
        id: &str,
        key_hash: &str,
        key_label: &str,
        is_shared_key: bool,
        ping_ms: Option<u32>,
        ping_tested: bool,
        loss: Option<u32>,
    ) -> RouteProfile {
        RouteProfile {
            id: id.into(),
            name: id.into(),
            endpoint_host: "1.1.1.1".into(),
            endpoint_port: 51820,
            source: if is_shared_key {
                RouteSource::Builtin
            } else {
                RouteSource::ExistingGoLive
            },
            raw_config: "".into(),
            key_hash: key_hash.into(),
            key_label: key_label.into(),
            is_shared_key,
            fallback_only: false,
            ping_ms,
            ping_tested,
            last_loss_pct: loss,
        }
    }

    #[test]
    fn shared_key_map_detects_duplicate_builtin_keys() {
        let map = build_builtin_key_map();
        let routes = builtin_zero_conta_specs();
        assert_eq!(map.len(), 6);
        assert!(routes.len() > map.len());
        for &(_, _, key, _, _, _, _) in routes {
            let raw = format!("[Interface]\nPrivateKey = {key}\n[Peer]\nPublicKey = X=\nEndpoint = 192.0.2.1:51820\n");
            let (hash, label, shared) = classify_key(&raw, &map);
            assert!(shared);
            assert_eq!(map.get(&hash), Some(&label));
            assert!(label.starts_with("Chave #"));
        }
    }

    #[test]
    fn pick_next_route_skips_cooldown_and_prefers_different_host() {
        let mut r1 = mk_route("r1", "k1", "Chave #1", true, Some(100), true, Some(0));
        r1.endpoint_host = "194.180.34.4".into();
        let mut r2 = mk_route("r2", "k2", "Chave #2", true, Some(100), true, Some(0));
        r2.endpoint_host = "195.86.56.193".into();
        let mut r3 = mk_route("r3", "k3", "Chave #3", true, Some(110), true, Some(0));
        r3.endpoint_host = "194.180.34.9".into();

        let routes = [r1, r2, r3];
        let next = pick_next_route_with_cooldown(&routes, "k1", &[], &["r2".into()]).unwrap();
        assert_eq!(next.id, "r3");
    }

    #[test]
    fn pick_next_route_prefers_free_sibling_sharing_same_key_over_cooldown() {
        let mut cur = mk_route("cur", "k0", "Chave #0", true, Some(100), true, Some(0));
        cur.endpoint_host = "195.86.56.193".into();
        let mut sib_cool = mk_route("sib-cool", "k1", "Chave #1", true, Some(90), true, Some(0));
        sib_cool.endpoint_host = "194.180.34.4".into();
        let mut sib_free = mk_route("sib-free", "k1", "Chave #1", true, Some(115), true, Some(0));
        sib_free.endpoint_host = "194.180.34.9".into();

        let routes = [cur, sib_cool, sib_free];
        let next = pick_next_route_with_cooldown(&routes, "k0", &[], &["sib-cool".into()]).unwrap();
        assert_eq!(next.id, "sib-free");
    }

    #[test]
    fn resolves_custom_data_dir_safely() {
        let fallback = resolve_data_dir_with_override(None);
        assert!(fallback.to_string_lossy().ends_with("GoLiveBypass-RustCord"));
        let custom = resolve_data_dir_with_override(Some(r"D:\GoLiveData"));
        assert_eq!(custom, PathBuf::from(r"D:\GoLiveData"));
        assert_eq!(resolve_data_dir_with_override(Some("relative/path")), fallback);
        assert_eq!(resolve_data_dir_with_override(Some(r#"C:\Bad"Quote"#)), fallback);
        assert_eq!(resolve_data_dir_with_override(Some("   ")), fallback);
    }

    #[test]
    fn loads_legacy_settings_json_with_new_defaults() {
        let legacy = r#"{
            "selected_route_id": "zc:mx-free-16",
            "tunnel_ipv6": false,
            "restart_rustcord_on_activate": false,
            "economy_mode": "Off",
            "economy_delay_secs": 5,
            "fixed_timer_secs": 25,
            "minimize_to_tray_on_close": true,
            "auto_activate_on_block": false,
            "manual_rustcord_path": null,
            "hotkey_enabled": true
        }"#;
        let parsed: AppSettings = serde_json::from_str(legacy).unwrap();
        assert_eq!(parsed.selected_route_id, "zc:mx-free-16");
        assert!(parsed.auto_failover_on_instability);
        assert!(!parsed.start_with_windows);
        assert_eq!(parsed.hotkey_shortcut, "Ctrl+Shift+G");
    }
}
