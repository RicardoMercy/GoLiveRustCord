//! Zero-subprocess native Win32 primitives.
//! Eliminates polling calls to powershell.exe / tasklist.exe / sc.exe / ping.exe / ipconfig.exe
//! so gaming 1% and 0.1% lows are never disturbed.

#[cfg(not(windows))]
use std::net::Ipv4Addr;
#[cfg(not(windows))]
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceQueryResult {
    Missing,
    Stopped { binary_path: Option<String> },
    Running { binary_path: Option<String> },
    Other { state: u32, binary_path: Option<String> },
}

#[cfg(windows)]
mod imp {
    use super::ServiceQueryResult;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::{Mutex, OnceLock};
    use std::time::SystemTime;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, GlobalFree, ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST,
        FALSE, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
    };
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteKeyValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
        RegSetKeyValueW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_BINARY,
        RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
        QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STOPPED,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, SetPriorityClass, SetProcessWorkingSetSize, SetThreadPriority,
        TerminateProcess, WaitForSingleObject, BELOW_NORMAL_PRIORITY_CLASS,
        NORMAL_PRIORITY_CLASS, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        THREAD_PRIORITY_BELOW_NORMAL,
    };

    const SYNCHRONIZE: u32 = 0x0010_0000;
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const CF_UNICODETEXT: u32 = 13;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    const VS_FIXEDFILEINFO_SIGNATURE: u32 = 0xFEEF_04BD;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct VsFixedFileInfo {
        dw_signature: u32,
        dw_struc_version: u32,
        dw_file_version_ms: u32,
        dw_file_version_ls: u32,
        dw_product_version_ms: u32,
        dw_product_version_ls: u32,
        dw_file_flags_mask: u32,
        dw_file_flags: u32,
        dw_file_os: u32,
        dw_file_type: u32,
        dw_file_subtype: u32,
        dw_file_date_ms: u32,
        dw_file_date_ls: u32,
    }

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[link(name = "version")]
    unsafe extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> HANDLE;
        fn IcmpCloseHandle(icmp_handle: HANDLE) -> i32;
        fn IcmpSendEcho(
            icmp_handle: HANDLE,
            destination_address: u32,
            request_data: *const c_void,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    #[link(name = "dnsapi")]
    unsafe extern "system" {
        fn DnsFlushResolverCache() -> i32;
    }

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn query_image_path_for_pid(pid: u32) -> Option<PathBuf> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok != 0 && len > 0 {
                Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
            } else {
                None
            }
        }
    }

    pub fn enumerate_processes_by_name(image_name: &str) -> Vec<(u32, Option<PathBuf>)> {
        let mut out = Vec::new();
        let target = image_name.to_ascii_lowercase();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let name = utf16_z_to_string(&entry.szExeFile);
                    if name.eq_ignore_ascii_case(&target) && entry.th32ProcessID != 0 {
                        let path = query_image_path_for_pid(entry.th32ProcessID);
                        out.push((entry.th32ProcessID, path));
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    pub fn is_pid_running(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if h.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut exit_code);
            CloseHandle(h);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }

    pub fn terminate_pid_and_wait(pid: u32, timeout_ms: u32) -> bool {
        if pid == 0 {
            return true;
        }
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
            if h.is_null() {
                return !is_pid_running(pid);
            }
            let _ = TerminateProcess(h, 1);
            let res = WaitForSingleObject(h, timeout_ms);
            CloseHandle(h);
            res == WAIT_OBJECT_0 || !is_pid_running(pid)
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct VersionCacheKey {
        path: String,
        len: u64,
        modified: Option<SystemTime>,
    }

    #[derive(Clone, Debug)]
    struct CachedVersion {
        file_ver: (u32, u32, u32, u32),
        product_ver: String,
    }

    fn read_fixed_version_uncached(path: &Path) -> Option<CachedVersion> {
        let path_w = wide(&path.to_string_lossy());
        unsafe {
            let mut dummy: u32 = 0;
            let size = GetFileVersionInfoSizeW(path_w.as_ptr(), &mut dummy);
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            if GetFileVersionInfoW(path_w.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) == 0 {
                return None;
            }
            let root = wide("\\");
            let mut ptr: *mut c_void = null_mut();
            let mut len: u32 = 0;
            if VerQueryValueW(buf.as_ptr() as *const c_void, root.as_ptr(), &mut ptr, &mut len) == 0
                || ptr.is_null()
                || (len as usize) < size_of::<VsFixedFileInfo>()
            {
                return None;
            }
            let info = &*(ptr as *const VsFixedFileInfo);
            if info.dw_signature != VS_FIXEDFILEINFO_SIGNATURE {
                return None;
            }
            let fv = (
                info.dw_file_version_ms >> 16,
                info.dw_file_version_ms & 0xFFFF,
                info.dw_file_version_ls >> 16,
                info.dw_file_version_ls & 0xFFFF,
            );
            let pv_maj = info.dw_product_version_ms >> 16;
            let pv_min = info.dw_product_version_ms & 0xFFFF;
            let pv_pat = info.dw_product_version_ls >> 16;
            let pv_bld = info.dw_product_version_ls & 0xFFFF;
            let product_ver = if pv_bld > 0 {
                format!("{pv_maj}.{pv_min}.{pv_pat}.{pv_bld}")
            } else {
                format!("{pv_maj}.{pv_min}.{pv_pat}")
            };
            Some(CachedVersion {
                file_ver: fv,
                product_ver,
            })
        }
    }

    fn read_fixed_version_cached(path: &Path) -> Option<CachedVersion> {
        static CACHE: OnceLock<Mutex<HashMap<VersionCacheKey, Option<CachedVersion>>>> =
            OnceLock::new();
        let meta = std::fs::metadata(path).ok()?;
        let key = VersionCacheKey {
            path: path.to_string_lossy().to_ascii_lowercase(),
            len: meta.len(),
            modified: meta.modified().ok(),
        };
        let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock() {
            if let Some(hit) = guard.get(&key) {
                return hit.clone();
            }
        }
        let val = read_fixed_version_uncached(path);
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 64 {
                guard.clear();
            }
            guard.insert(key, val.clone());
        }
        val
    }

    pub fn read_pe_file_version(path: &Path) -> Option<(u32, u32, u32, u32)> {
        read_fixed_version_cached(path).map(|v| v.file_ver)
    }

    pub fn read_pe_product_version(path: &Path) -> Option<String> {
        read_fixed_version_cached(path).map(|v| v.product_ver)
    }

    pub fn query_service_state(name: &str) -> ServiceQueryResult {
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return ServiceQueryResult::Missing;
            }
            let name_w = wide(name);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    ServiceQueryResult::Missing
                } else {
                    // Retry with status-only for kernel drivers / limited rights
                    let scm2 = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
                    if scm2.is_null() {
                        return ServiceQueryResult::Missing;
                    }
                    let svc2 = OpenServiceW(scm2, name_w.as_ptr(), SERVICE_QUERY_STATUS);
                    if svc2.is_null() {
                        CloseServiceHandle(scm2);
                        return ServiceQueryResult::Missing;
                    }
                    let mut status: SERVICE_STATUS = zeroed();
                    let ok = QueryServiceStatus(svc2, &mut status);
                    CloseServiceHandle(svc2);
                    CloseServiceHandle(scm2);
                    if ok == 0 {
                        return ServiceQueryResult::Missing;
                    }
                    return match status.dwCurrentState {
                        SERVICE_RUNNING => ServiceQueryResult::Running { binary_path: None },
                        SERVICE_STOPPED => ServiceQueryResult::Stopped { binary_path: None },
                        other => ServiceQueryResult::Other {
                            state: other,
                            binary_path: None,
                        },
                    };
                };
            }

            let mut status: SERVICE_STATUS = zeroed();
            let ok = QueryServiceStatus(svc, &mut status);
            let mut binary_path = None;
            let mut needed: u32 = 0;
            let _ = QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
            if needed > 0 && needed <= 65_536 {
                let mut buf = vec![0u8; needed as usize];
                let cfg_ptr = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
                if QueryServiceConfigW(svc, cfg_ptr, needed, &mut needed) != 0 {
                    let bp = (*cfg_ptr).lpBinaryPathName;
                    if !bp.is_null() {
                        let mut len = 0usize;
                        while *bp.add(len) != 0 && len < 4096 {
                            len += 1;
                        }
                        if len > 0 {
                            binary_path = Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                                bp, len,
                            )));
                        }
                    }
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return ServiceQueryResult::Missing;
            }
            match status.dwCurrentState {
                SERVICE_RUNNING => ServiceQueryResult::Running { binary_path },
                SERVICE_STOPPED => ServiceQueryResult::Stopped { binary_path },
                other => ServiceQueryResult::Other {
                    state: other,
                    binary_path,
                },
            }
        }
    }

    pub fn icmp_ping_ipv4(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
        let payload = b"GoLiveRustCordPingProbe012345678";
        let dest = u32::from_ne_bytes(ip.octets());
        let reply_size = (size_of::<IcmpEchoReply>() + payload.len() + 64) as u32;
        let mut reply_buf = vec![0u8; reply_size as usize];
        unsafe {
            let handle = IcmpCreateFile();
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return None;
            }
            let count = IcmpSendEcho(
                handle,
                dest,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                null(),
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_size,
                timeout_ms.max(100),
            );
            IcmpCloseHandle(handle);
            if count == 0 {
                return None;
            }
            let reply = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
            if reply.status == 0 {
                Some(reply.round_trip_time.max(1))
            } else {
                None
            }
        }
    }

    pub fn flush_dns_cache() -> bool {
        unsafe { DnsFlushResolverCache() != 0 }
    }

    pub fn is_process_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub fn shell_execute_runas(exe: &Path, args: &str) -> Result<Option<isize>, u32> {
        let verb_w = wide("runas");
        let file_w = wide(&exe.to_string_lossy());
        let params_w = wide(args);
        unsafe {
            let mut sei: SHELLEXECUTEINFOW = zeroed();
            sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.nShow = SW_HIDE;
            if ShellExecuteExW(&mut sei) == 0 {
                return Err(GetLastError());
            }
            if sei.hProcess.is_null() {
                Ok(None)
            } else {
                Ok(Some(sei.hProcess as isize))
            }
        }
    }

    pub fn is_reparse_point(path: &Path) -> bool {
        let p_w = wide(&path.to_string_lossy());
        unsafe {
            let attrs = GetFileAttributesW(p_w.as_ptr());
            attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
    }

    pub fn set_low_priority(low: bool) {
        unsafe {
            let class = if low {
                BELOW_NORMAL_PRIORITY_CLASS
            } else {
                NORMAL_PRIORITY_CLASS
            };
            let _ = SetPriorityClass(GetCurrentProcess(), class);
        }
    }

    pub fn set_current_thread_below_normal() {
        unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
        }
    }

    pub fn trim_working_set() {
        unsafe {
            let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
        }
    }

    pub fn process_working_set_kb() -> Option<u64> {
        unsafe {
            let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
            pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
                Some((pmc.WorkingSetSize as u64) / 1024)
            } else {
                None
            }
        }
    }

    pub fn copy_text_to_clipboard(text: &str) -> bool {
        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = utf16.len() * size_of::<u16>();
        unsafe {
            let mut opened = false;
            for attempt in 0..5 {
                if OpenClipboard(null_mut()) != 0 {
                    opened = true;
                    break;
                }
                if attempt < 4 {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                }
            }
            if !opened {
                return false;
            }
            if EmptyClipboard() == 0 {
                CloseClipboard();
                return false;
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                CloseClipboard();
                return false;
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                GlobalFree(hmem);
                CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            GlobalUnlock(hmem);
            let placed = SetClipboardData(CF_UNICODETEXT, hmem as HANDLE);
            CloseClipboard();
            if placed.is_null() {
                GlobalFree(hmem);
                false
            } else {
                true
            }
        }
    }

    pub fn read_registry_sz(hive: HKEY, subkey: &str, value_name: &str) -> Option<String> {
        let sub_w = wide(subkey);
        let val_w = wide(value_name);
        let val_ptr = if value_name.is_empty() {
            null()
        } else {
            val_w.as_ptr()
        };
        unsafe {
            let mut bytes: u32 = 0;
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_ptr,
                RRF_RT_REG_SZ,
                null_mut(),
                null_mut(),
                &mut bytes,
            );
            if status != 0 || bytes < 2 || bytes > 65_536 {
                return None;
            }
            let mut buf = vec![0u16; (bytes as usize + 1) / 2];
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_ptr,
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            );
            if status != 0 {
                return None;
            }
            Some(utf16_z_to_string(&buf))
        }
    }

    pub fn read_registry_dword(hive: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
        let sub_w = wide(subkey);
        let val_w = wide(value_name);
        let mut val: u32 = 0;
        let mut bytes: u32 = size_of::<u32>() as u32;
        unsafe {
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                &mut val as *mut u32 as *mut c_void,
                &mut bytes,
            );
            if status == 0 {
                Some(val)
            } else {
                None
            }
        }
    }

    pub fn read_registry_binary(hive: HKEY, subkey: &str, value_name: &str) -> Option<Vec<u8>> {
        let sub_w = wide(subkey);
        let val_w = wide(value_name);
        unsafe {
            let mut bytes: u32 = 0;
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_BINARY,
                null_mut(),
                null_mut(),
                &mut bytes,
            );
            if status != 0 || bytes == 0 || bytes > 4096 {
                return None;
            }
            let mut buf = vec![0u8; bytes as usize];
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_w.as_ptr(),
                RRF_RT_REG_BINARY,
                null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            );
            if status == 0 {
                buf.truncate(bytes as usize);
                Some(buf)
            } else {
                None
            }
        }
    }

    pub fn write_registry_sz(hive: HKEY, subkey: &str, value_name: &str, value: &str) -> Result<(), u32> {
        let sub_w = wide(subkey);
        let val_w = wide(value_name);
        let data_w = wide(value);
        let bytes = (data_w.len() * size_of::<u16>()) as u32;
        unsafe {
            let status = RegSetKeyValueW(
                hive,
                sub_w.as_ptr(),
                val_w.as_ptr(),
                REG_SZ,
                data_w.as_ptr() as *const c_void,
                bytes,
            );
            if status == 0 {
                Ok(())
            } else {
                Err(status as u32)
            }
        }
    }

    pub fn delete_registry_value(hive: HKEY, subkey: &str, value_name: &str) -> Result<(), u32> {
        let sub_w = wide(subkey);
        let val_w = wide(value_name);
        unsafe {
            let status = RegDeleteKeyValueW(hive, sub_w.as_ptr(), val_w.as_ptr());
            if status == 0 || status == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(status as u32)
            }
        }
    }

    pub fn enum_registry_subkeys(hive: HKEY, subkey: &str, max_keys: usize) -> Vec<String> {
        let mut out = Vec::new();
        let sub_w = wide(subkey);
        unsafe {
            let mut key: HKEY = null_mut();
            if RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut key) != 0 {
                return out;
            }
            let mut name_buf = vec![0u16; 256];
            for idx in 0..(max_keys as u32) {
                let mut len = name_buf.len() as u32;
                let st = RegEnumKeyExW(
                    key,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                );
                if st != 0 {
                    break;
                }
                out.push(String::from_utf16_lossy(&name_buf[..len as usize]));
            }
            RegCloseKey(key);
        }
        out
    }

    pub fn os_version_string() -> String {
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let product = read_registry_sz(HKEY_LOCAL_MACHINE, key, "ProductName")
            .unwrap_or_else(|| "Windows".into());
        let display = read_registry_sz(HKEY_LOCAL_MACHINE, key, "DisplayVersion").unwrap_or_default();
        let build = read_registry_sz(HKEY_LOCAL_MACHINE, key, "CurrentBuildNumber")
            .unwrap_or_else(|| "?".into());
        let ubr = read_registry_dword(HKEY_LOCAL_MACHINE, key, "UBR").unwrap_or(0);
        // Windows 11 still reports "Windows 10" in ProductName for builds >= 22000
        let fixed_product = if build.parse::<u32>().unwrap_or(0) >= 22000 {
            product.replace("Windows 10", "Windows 11")
        } else {
            product
        };
        if display.is_empty() {
            format!("{fixed_product} (build {build}.{ubr})")
        } else {
            format!("{fixed_product} {display} (build {build}.{ubr})")
        }
    }

    pub fn bcrypt_fill_random(buf: &mut [u8]) -> Result<(), String> {
        if buf.is_empty() {
            return Ok(());
        }
        let status = unsafe {
            BCryptGenRandom(
                null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("BCryptGenRandom falhou (NTSTATUS 0x{status:08x})"))
        }
    }

    pub fn open_process_wait_handle(pid: u32) -> Option<isize> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if h.is_null() {
                None
            } else {
                Some(h as isize)
            }
        }
    }

    pub fn close_handle(raw: isize) {
        if raw != 0 {
            unsafe {
                CloseHandle(raw as HANDLE);
            }
        }
    }

    pub fn is_handle_signaled(raw: isize) -> bool {
        if raw == 0 {
            return true;
        }
        unsafe { WaitForSingleObject(raw as HANDLE, 0) == WAIT_OBJECT_0 }
    }

    pub fn wait_any_handle(handles: &[isize], timeout_ms: u32) -> Option<usize> {
        use windows_sys::Win32::System::Threading::WaitForMultipleObjects;
        let ptrs: Vec<HANDLE> = handles.iter().copied().filter(|&h| h != 0).map(|h| h as HANDLE).collect();
        if ptrs.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
            return None;
        }
        let res = unsafe { WaitForMultipleObjects(ptrs.len() as u32, ptrs.as_ptr(), FALSE, timeout_ms) };
        if res >= WAIT_OBJECT_0 && res < WAIT_OBJECT_0 + (ptrs.len() as u32) {
            Some((res - WAIT_OBJECT_0) as usize)
        } else {
            None
        }
    }

    /// Native Win32 Open File dialog (`GetOpenFileNameW`) — replaces `rfd` with zero bloat.
    /// `filter_pairs`: e.g. `&[("WireGuard (*.conf)", "*.conf"), ("Todos os arquivos", "*.*")]`.
    pub fn pick_file_dialog(
        owner_hwnd: isize,
        title: &str,
        filter_pairs: &[(&str, &str)],
    ) -> Option<PathBuf> {
        use windows_sys::Win32::UI::Controls::Dialogs::{
            GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };

        let mut filter_w: Vec<u16> = Vec::new();
        for (label, pattern) in filter_pairs {
            filter_w.extend(label.encode_utf16());
            filter_w.push(0);
            filter_w.extend(pattern.encode_utf16());
            filter_w.push(0);
        }
        filter_w.push(0);

        let title_w = wide(title);
        let mut file_buf = vec![0u16; 1024];

        let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
        ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner_hwnd as windows_sys::Win32::Foundation::HWND;
        ofn.lpstrFilter = filter_w.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title_w.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
            if end > 0 {
                return Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])));
            }
        }
        None
    }

    pub fn open_url(url: &str) {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let op = wide("open");
        let target = wide(url);
        unsafe {
            ShellExecuteW(null_mut(), op.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL);
        }
    }


}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod stub {
    use super::ServiceQueryResult;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    pub fn enumerate_processes_by_name(_image_name: &str) -> Vec<(u32, Option<PathBuf>)> {
        Vec::new()
    }
    pub fn is_pid_running(_pid: u32) -> bool {
        false
    }
    pub fn terminate_pid_and_wait(_pid: u32, _timeout_ms: u32) -> bool {
        true
    }
    pub fn read_pe_file_version(_path: &Path) -> Option<(u32, u32, u32, u32)> {
        None
    }
    pub fn read_pe_product_version(_path: &Path) -> Option<String> {
        None
    }
    pub fn query_service_state(_name: &str) -> ServiceQueryResult {
        ServiceQueryResult::Missing
    }
    pub fn icmp_ping_ipv4(_ip: Ipv4Addr, _timeout_ms: u32) -> Option<u32> {
        None
    }
    pub fn flush_dns_cache() -> bool {
        false
    }
    pub fn is_process_elevated() -> bool {
        false
    }
    pub fn shell_execute_runas(_exe: &Path, _args: &str) -> Result<Option<isize>, u32> {
        Err(1)
    }
    pub fn is_reparse_point(_path: &Path) -> bool {
        false
    }
    pub fn set_low_priority(_low: bool) {}
    pub fn set_current_thread_below_normal() {}
    pub fn trim_working_set() {}
    pub fn process_working_set_kb() -> Option<u64> {
        None
    }
    pub fn copy_text_to_clipboard(_text: &str) -> bool {
        false
    }
    pub fn os_version_string() -> String {
        "non-windows".into()
    }
    pub fn bcrypt_fill_random(_buf: &mut [u8]) -> Result<(), String> {
        Err("non-windows".into())
    }
    pub fn open_process_wait_handle(_pid: u32) -> Option<isize> {
        None
    }
    pub fn close_handle(_raw: isize) {}
    pub fn is_handle_signaled(_raw: isize) -> bool {
        true
    }
    pub fn wait_any_handle(_handles: &[isize], timeout_ms: u32) -> Option<usize> {
        std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
        None
    }
    pub fn pick_file_dialog(
        _owner_hwnd: isize,
        _title: &str,
        _filter_pairs: &[(&str, &str)],
    ) -> Option<PathBuf> {
        None
    }
    pub fn open_url(_url: &str) {}
}

#[cfg(not(windows))]
pub use stub::*;
