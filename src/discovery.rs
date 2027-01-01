//! Zero-subprocess native Win32 discovery for RustCord (`rustcord.exe`).
//! Never spawns PowerShell or tasklist.exe during detection or polling.

use crate::win32;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RustCordInstall {
    pub exe_path: PathBuf,
    pub detected_by: &'static str,
    pub version: Option<String>,
}

/// Validates that a path points to a real `rustcord.exe` without traversal, UNC, or control chars.
pub fn validate_rustcord_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"');
    let trimmed = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '"' || c == ',')
    {
        return None;
    }
    if trimmed.starts_with(r"\\") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if trimmed[2..].contains(':') {
        return None;
    }
    if trimmed.split(['\\', '/']).any(|seg| seg == "..") {
        return None;
    }
    let path = PathBuf::from(trimmed);
    let fname = path.file_name()?.to_str()?;
    if !fname.eq_ignore_ascii_case("rustcord.exe") {
        return None;
    }
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Discovers RustCord in order of trust using native Win32 calls:
/// 1. User manual override
/// 2. Running `rustcord.exe` process via Toolhelp32 + QueryFullProcessImageNameW
/// 3. Known installation roots
/// 4. Windows Registry (`App Paths`, `rustcord://` URL handler, `Uninstall`)
pub fn discover_rustcord(manual_override: Option<&str>) -> Option<RustCordInstall> {
    let running = win32::enumerate_processes_by_name("rustcord.exe");
    discover_rustcord_with_procs(manual_override, &running)
}

pub fn discover_rustcord_with_procs(
    manual_override: Option<&str>,
    running_procs: &[(u32, Option<PathBuf>)],
) -> Option<RustCordInstall> {
    if let Some(manual) = manual_override
        && let Some(exe) = validate_rustcord_path(manual)
    {
        return Some(RustCordInstall {
            version: win32::read_pe_product_version(&exe),
            exe_path: exe,
            detected_by: "manual",
        });
    }

    if let Some(exe) = running_procs
        .iter()
        .find_map(|(_, p)| p.as_ref().and_then(|pp| validate_rustcord_path(&pp.to_string_lossy())))
    {
        return Some(RustCordInstall {
            version: win32::read_pe_product_version(&exe),
            exe_path: exe,
            detected_by: "process",
        });
    }

    for candidate in known_root_candidates() {
        if let Some(exe) = validate_rustcord_path(&candidate.to_string_lossy()) {
            return Some(RustCordInstall {
                version: win32::read_pe_product_version(&exe),
                exe_path: exe,
                detected_by: "root",
            });
        }
    }

    if let Some(exe) = discover_from_registry() {
        return Some(RustCordInstall {
            version: win32::read_pe_product_version(&exe),
            exe_path: exe,
            detected_by: "registry",
        });
    }

    None
}

fn known_root_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for env_var in [
        "LOCALAPPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
    ] {
        if let Ok(base) = std::env::var(env_var) {
            let b = PathBuf::from(base);
            out.push(b.join("Programs").join("RustCord").join("rustcord.exe"));
            out.push(b.join("RustCord").join("rustcord.exe"));
        }
    }
    out
}

fn discover_from_registry() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let hives = [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE];
        let direct_keys = [
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\RustCord.exe",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\RustCord.exe",
            r"Software\Classes\rustcord\shell\open\command",
            r"Software\WOW6432Node\Classes\rustcord\shell\open\command",
        ];
        for hive in hives {
            for sub in direct_keys {
                if let Some(raw) = win32::read_registry_sz(hive, sub, "")
                    && let Some(cleaned) = extract_exe_from_registry_value(&raw)
                    && let Some(valid) = validate_rustcord_path(&cleaned)
                {
                    return Some(valid);
                }
            }
            for root in [
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            ] {
                for subname in win32::enum_registry_subkeys(hive, root, 2048) {
                    let full = format!(r"{root}\{subname}");
                    let Some(dn) = win32::read_registry_sz(hive, &full, "DisplayName") else {
                        continue;
                    };
                    if !dn.to_ascii_lowercase().contains("rustcord") {
                        continue;
                    }
                    if let Some(loc) = win32::read_registry_sz(hive, &full, "InstallLocation") {
                        let candidate = Path::new(&loc).join("rustcord.exe");
                        if let Some(valid) = validate_rustcord_path(&candidate.to_string_lossy()) {
                            return Some(valid);
                        }
                    }
                    if let Some(icon) = win32::read_registry_sz(hive, &full, "DisplayIcon") {
                        if let Some(cleaned) = extract_exe_from_registry_value(&icon) {
                            if let Some(valid) = validate_rustcord_path(&cleaned) {
                                return Some(valid);
                            }
                        }
                    }
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    None
}

pub fn extract_exe_from_registry_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_icon_idx = if let Some(pos) = trimmed.rfind(',') {
        let suffix = trimmed[pos + 1..].trim();
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit() || c == '-') {
            trimmed[..pos].trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    if let Some(rest) = without_icon_idx.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let lower = without_icon_idx.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        return Some(without_icon_idx[..pos + 4].trim().to_string());
    }
    None
}

/// Returns PIDs of currently running `rustcord.exe` instances via native Toolhelp32 (0 subprocesses).
pub fn running_rustcord_pids() -> Vec<u32> {
    win32::enumerate_processes_by_name("rustcord.exe")
        .into_iter()
        .map(|(pid, _)| pid)
        .collect()
}

/// Terminates ONLY `rustcord.exe` PIDs using native Win32 — never touches Discord/Vesktop/Equibop.
pub fn kill_rustcord_only() -> Result<(), String> {
    let pids = running_rustcord_pids();
    if pids.is_empty() {
        return Ok(());
    }
    for pid in pids {
        let _ = win32::terminate_pid_and_wait(pid, 4000);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if running_rustcord_pids().is_empty() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
    Err("O processo rustcord.exe não encerrou a tempo.".to_string())
}

/// Launches RustCord natively with ZERO Chromium flags (never `--disable-quic`).
pub fn launch_rustcord_native(exe_path: &Path) -> Result<(), String> {
    if !exe_path.is_file() {
        return Err(format!(
            "Executável do RustCord não encontrado: {}",
            exe_path.display()
        ));
    }
    let mut cmd = Command::new(exe_path);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    cmd.spawn()
        .map_err(|e| format!("Falha ao abrir RustCord: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_exe_from_display_icon_and_url_handler() {
        assert_eq!(
            extract_exe_from_registry_value(
                r#"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe,0"#
            ),
            Some(r"C:\Users\TestUser\AppData\Local\Programs\RustCord\rustcord.exe".to_string())
        );
        assert_eq!(
            extract_exe_from_registry_value(
                r#""C:\Program Files\RustCord\rustcord.exe" "%1""#
            ),
            Some(r"C:\Program Files\RustCord\rustcord.exe".to_string())
        );
    }

    #[test]
    fn rejects_traversal_and_non_rustcord_exe() {
        assert!(validate_rustcord_path(r"C:\foo\..\rustcord.exe").is_none());
        assert!(validate_rustcord_path(r"\\server\share\rustcord.exe").is_none());
        assert!(validate_rustcord_path(r"C:\Apps\Discord.exe").is_none());
    }
}
