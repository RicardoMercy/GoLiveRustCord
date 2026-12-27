//! Native Windows startup integration (HKCU Run key + StartupApproved awareness).
//! Self-heals the Run key path on launch and tracks live NTFS moves while running.

use std::path::{Path, PathBuf};

pub const START_MINIMIZED_FLAG: &str = "--start-minimized";
#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const APPROVED_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
#[cfg(windows)]
const VALUE_NAME: &str = "GoLiveRustCord";

pub fn started_minimized() -> bool {
    std::env::args_os()
        .skip(1)
        .any(|a| a == START_MINIMIZED_FLAG)
}

pub fn format_run_command(exe: &Path, minimized: bool) -> String {
    if minimized {
        format!("\"{}\" {}", exe.display(), START_MINIMIZED_FLAG)
    } else {
        format!("\"{}\"", exe.display())
    }
}

pub fn parse_exe_from_command(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim_start();
    let exe = match trimmed.strip_prefix('"') {
        Some(rest) => rest.split_once('"')?.0,
        None => trimmed.split_whitespace().next()?,
    };
    if exe.is_empty() {
        None
    } else {
        Some(PathBuf::from(exe))
    }
}

pub fn is_startup_approved_enabled(bytes: &[u8]) -> bool {
    // Windows Task Manager marks a Run entry disabled when byte 0 is odd (e.g. 0x03).
    // Even (0x02, 0x06) or absent means enabled.
    bytes.first().map(|b| b & 1 == 0).unwrap_or(true)
}

pub fn strip_extended_path_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn is_temp_updater_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            n.starts_with(".GoLiveRustCord-old-") || n.starts_with(".GoLiveRustCord-update-")
        })
}

#[cfg(windows)]
pub fn is_enabled() -> bool {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
    let Some(cmd) = crate::win32::read_registry_sz(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME) else {
        return false;
    };
    if parse_exe_from_command(&cmd).is_none() {
        return false;
    }
    if let Some(approved) =
        crate::win32::read_registry_binary(HKEY_CURRENT_USER, APPROVED_KEY, VALUE_NAME)
    {
        return is_startup_approved_enabled(&approved);
    }
    true
}

#[cfg(windows)]
pub fn set_enabled(enable: bool) -> Result<(), String> {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
    if enable {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Não consegui localizar o executável atual: {e}"))?;
        let cmd = format_run_command(&exe, true);
        crate::win32::write_registry_sz(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME, &cmd)
            .map_err(|code| format!("Falha ao registrar inicialização no Windows (erro {code})."))?;
        // Clear any Task Manager "Disabled" marker so toggling ON actually takes effect.
        let _ = crate::win32::delete_registry_value(HKEY_CURRENT_USER, APPROVED_KEY, VALUE_NAME);
        Ok(())
    } else {
        crate::win32::delete_registry_value(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME)
            .map_err(|code| format!("Falha ao remover inicialização do Windows (erro {code})."))?;
        let _ = crate::win32::delete_registry_value(HKEY_CURRENT_USER, APPROVED_KEY, VALUE_NAME);
        Ok(())
    }
}

/// If startup is enabled and the stored path differs from the running `.exe`,
/// silently updates `HKCU\...\Run` to match the new location. Never creates a key if disabled.
#[cfg(windows)]
pub fn sync_path_if_enabled() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    sync_path_if_enabled_for(&exe)
}

#[cfg(windows)]
pub fn sync_path_if_enabled_for(exe: &Path) -> bool {
    use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
    if is_temp_updater_name(exe) || !is_enabled() {
        return false;
    }
    let Some(cmd) = crate::win32::read_registry_sz(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME) else {
        return false;
    };
    let Some(stored) = parse_exe_from_command(&cmd) else {
        return false;
    };
    if stored
        .to_string_lossy()
        .eq_ignore_ascii_case(&exe.to_string_lossy())
    {
        return false;
    }
    let next_cmd = format_run_command(exe, true);
    crate::win32::write_registry_sz(HKEY_CURRENT_USER, RUN_KEY, VALUE_NAME, &next_cmd).is_ok()
}

/// Holds a non-blocking `FILE_READ_ATTRIBUTES` handle with full sharing (`FILE_SHARE_READ | WRITE | DELETE`)
/// so Windows reports the real live path via `GetFinalPathNameByHandleW` even after a same-drive move.
#[cfg(windows)]
pub struct ExeMoveTracker {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for ExeMoveTracker {}

#[cfg(windows)]
impl ExeMoveTracker {
    pub fn for_current_exe() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        Self::for_path(&exe)
    }

    pub fn for_path(path: &Path) -> Option<Self> {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;

        let wide = crate::win32::wide(&path.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self { handle })
        }
    }

    pub fn current_live_path(&self) -> Option<PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::{
            GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
        };
        let mut buf = vec![0u16; 1024];
        let len = unsafe {
            GetFinalPathNameByHandleW(self.handle, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
        };
        if len == 0 {
            return None;
        }
        if len as usize >= buf.len() {
            buf.resize(len as usize + 1, 0);
            let len2 = unsafe {
                GetFinalPathNameByHandleW(
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    VOLUME_NAME_DOS,
                )
            };
            if len2 == 0 || len2 as usize >= buf.len() {
                return None;
            }
            let raw = String::from_utf16_lossy(&buf[..len2 as usize]);
            return Some(PathBuf::from(strip_extended_path_prefix(&raw)));
        }
        let raw = String::from_utf16_lossy(&buf[..len as usize]);
        Some(PathBuf::from(strip_extended_path_prefix(&raw)))
    }

    pub fn sync_autostart_if_moved(&self) -> bool {
        let Some(live) = self.current_live_path() else {
            return false;
        };
        sync_path_if_enabled_for(&live)
    }
}

#[cfg(windows)]
impl Drop for ExeMoveTracker {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn is_enabled() -> bool {
    false
}

#[cfg(not(windows))]
pub fn set_enabled(_enable: bool) -> Result<(), String> {
    Err("Inicialização automática disponível apenas no Windows.".into())
}

#[cfg(not(windows))]
pub fn sync_path_if_enabled() -> bool {
    false
}

#[cfg(not(windows))]
pub fn sync_path_if_enabled_for(_exe: &Path) -> bool {
    false
}

#[cfg(not(windows))]
pub struct ExeMoveTracker;

#[cfg(not(windows))]
impl ExeMoveTracker {
    pub fn for_current_exe() -> Option<Self> {
        None
    }
    pub fn sync_autostart_if_moved(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_run_command() {
        let p = Path::new(r"C:\Apps\GoLive RustCord\GoLiveRustCord.exe");
        let cmd = format_run_command(p, true);
        assert_eq!(
            cmd,
            r#""C:\Apps\GoLive RustCord\GoLiveRustCord.exe" --start-minimized"#
        );
        assert_eq!(parse_exe_from_command(&cmd), Some(p.to_path_buf()));

        let plain = format_run_command(p, false);
        assert_eq!(plain, r#""C:\Apps\GoLive RustCord\GoLiveRustCord.exe""#);
        assert_eq!(parse_exe_from_command(&plain), Some(p.to_path_buf()));
    }

    #[test]
    fn checks_startup_approved_flag() {
        assert!(is_startup_approved_enabled(&[]));
        assert!(is_startup_approved_enabled(&[0x02, 0x00, 0x00]));
        assert!(is_startup_approved_enabled(&[0x06, 0x00, 0x00]));
        assert!(!is_startup_approved_enabled(&[0x03, 0x00, 0x00]));
        assert!(!is_startup_approved_enabled(&[0x01, 0x00, 0x00]));
    }

    #[test]
    fn strips_windows_extended_path_prefixes() {
        assert_eq!(
            strip_extended_path_prefix(r"\\?\C:\Users\Test\GoLiveRustCord.exe"),
            r"C:\Users\Test\GoLiveRustCord.exe"
        );
        assert_eq!(
            strip_extended_path_prefix(r"\\?\UNC\server\share\GoLiveRustCord.exe"),
            r"\\server\share\GoLiveRustCord.exe"
        );
        assert_eq!(
            strip_extended_path_prefix(r"C:\Plain\GoLiveRustCord.exe"),
            r"C:\Plain\GoLiveRustCord.exe"
        );
    }

    #[cfg(windows)]
    #[test]
    fn exe_move_tracker_follows_ntfs_rename() {
        let dir = std::env::temp_dir().join(format!("golive_move_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let src = dir.join("GoLiveRustCord-a.exe");
        let dst = dir.join("GoLiveRustCord-b.exe");
        std::fs::write(&src, b"MZTEST").unwrap();

        let tracker = ExeMoveTracker::for_path(&src).expect("should open attribute handle");
        std::fs::rename(&src, &dst).expect("handle must not block NTFS rename");

        let live = tracker.current_live_path().expect("must resolve moved path");
        assert!(
            live.to_string_lossy()
                .eq_ignore_ascii_case(&dst.to_string_lossy()),
            "expected {dst:?}, got {live:?}"
        );

        drop(tracker);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
