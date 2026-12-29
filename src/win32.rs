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
        CloseHandle, GetLastError, GlobalFree, LocalFree, ERROR_ACCESS_DENIED,
        ERROR_FILE_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_EXISTS, FALSE, HANDLE, INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        TOKEN_ELEVATION, TOKEN_QUERY,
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
        RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
        SetServiceObjectSecurity, StartServiceW, QUERY_SERVICE_CONFIGW, SC_MANAGER_ALL_ACCESS,
        SC_MANAGER_CONNECT, SERVICE_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_WIN32_OWN_PROCESS,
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

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    fn utf16_nul_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub fn best_interface_mtu_ipv4(ip: Ipv4Addr) -> Option<u32> {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetBestInterface, GetIfEntry2, MIB_IF_ROW2,
        };
        let dest = u32::from_ne_bytes(ip.octets());
        let mut if_index: u32 = 0;
        if unsafe { GetBestInterface(dest, &mut if_index) } != 0 || if_index == 0 {
            return None;
        }
        let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
        row.InterfaceIndex = if_index;
        if unsafe { GetIfEntry2(&mut row) } != 0 {
            return None;
        }
        if row.Mtu >= 576 {
            Some(row.Mtu)
        } else {
            None
        }
    }

    pub fn clear_orphan_tunnel_routes() -> bool {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            DeleteIpForwardEntry2, FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_TABLE2,
            MIB_IPFORWARD_TABLE2,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

        let mut if_table: *mut MIB_IF_TABLE2 = null_mut();
        if unsafe { GetIfTable2(&mut if_table) } != 0 || if_table.is_null() {
            return false;
        }
        let mut matched_luids: Vec<u64> = Vec::new();
        unsafe {
            let rows = std::slice::from_raw_parts(
                (*if_table).Table.as_ptr(),
                (*if_table).NumEntries as usize,
            );
            for row in rows {
                let alias = utf16_nul_to_string(&row.Alias);
                let desc = utf16_nul_to_string(&row.Description);
                if crate::win32::is_tunnel_adapter_name(&alias)
                    || crate::win32::is_tunnel_adapter_name(&desc)
                {
                    matched_luids.push(row.InterfaceLuid.Value);
                }
            }
            FreeMibTable(if_table.cast());
        }
        if matched_luids.is_empty() {
            return true;
        }

        let mut fwd_table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_table) } != 0 || fwd_table.is_null() {
            return false;
        }
        unsafe {
            let rows = std::slice::from_raw_parts(
                (*fwd_table).Table.as_ptr(),
                (*fwd_table).NumEntries as usize,
            );
            for row in rows {
                if row.DestinationPrefix.PrefixLength == 0
                    && matched_luids.contains(&row.InterfaceLuid.Value)
                {
                    let _ = DeleteIpForwardEntry2(row);
                }
            }
            FreeMibTable(fwd_table.cast());
        }
        true
    }

    pub fn query_process_command_line(pid: u32) -> Option<String> {
        const PROCESS_COMMAND_LINE_INFO: u32 = 60;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
        const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
        if pid == 0 {
            return None;
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf: Vec<u8> = vec![0u8; 1024];
        let mut ret_len: u32 = 0;
        let mut status = unsafe {
            NtQueryInformationProcess(
                h,
                PROCESS_COMMAND_LINE_INFO,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if (status == STATUS_INFO_LENGTH_MISMATCH || status == STATUS_BUFFER_TOO_SMALL)
            && (ret_len as usize) > buf.len()
            && (ret_len as usize) <= 65_536
        {
            buf.resize(ret_len as usize, 0u8);
            status = unsafe {
                NtQueryInformationProcess(
                    h,
                    PROCESS_COMMAND_LINE_INFO,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut ret_len,
                )
            };
        }
        unsafe { CloseHandle(h) };
        if status < 0 || buf.len() < size_of::<UnicodeString>() {
            return None;
        }
        let us = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<UnicodeString>()) };
        if us.buffer.is_null() || us.length == 0 {
            return None;
        }
        let base_addr = buf.as_ptr() as usize;
        let end_addr = base_addr.checked_add(buf.len())?;
        let str_addr = us.buffer as usize;
        let byte_len = us.length as usize;
        if str_addr < base_addr
            || str_addr.checked_add(byte_len)? > end_addr
            || !byte_len.is_multiple_of(2)
        {
            return None;
        }
        let chars = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
        Some(String::from_utf16_lossy(chars))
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

    pub fn query_process_image_path(pid: u32) -> Option<PathBuf> {
        query_image_path_for_pid(pid)
    }

    pub const TUNNEL_SERVICE_NAME: &str = "GoLiveRustCordTunnel";
    pub const TUNNEL_SERVICE_DISPLAY: &str = "GoLive RustCord Tunnel Helper";
    const SDDL_TUNNEL_SERVICE: &str =
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRPWP;;;IU)";
    const SDDL_REVISION_1: u32 = 1;

    pub fn helper_service_exe_path() -> PathBuf {
        let base = std::env::var_os("ProgramW6432")
            .or_else(|| std::env::var_os("ProgramFiles"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        base.join("GoLiveRustCord").join("GoLiveRustCord-Helper.exe")
    }

    pub fn is_tunnel_service_installed() -> bool {
        helper_service_exe_path().is_file()
            && !matches!(
                query_service_status_fast(TUNNEL_SERVICE_NAME),
                ServiceQueryResult::Missing
            )
    }

    fn wait_service_stopped(svc: *mut c_void, timeout_ms: u32) -> bool {
        let start = std::time::Instant::now();
        let limit = std::time::Duration::from_millis(timeout_ms as u64);
        let mut status: SERVICE_STATUS = unsafe { zeroed() };
        loop {
            if unsafe { QueryServiceStatus(svc, &mut status) } == 0 {
                return false;
            }
            if status.dwCurrentState == SERVICE_STOPPED {
                return true;
            }
            if start.elapsed() >= limit {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
        }
    }

    pub fn install_tunnel_service(source_exe: &Path) -> Result<(), String> {
        let helper_exe = helper_service_exe_path();
        let helper_dir = helper_exe
            .parent()
            .ok_or_else(|| "Pasta do serviço inválida.".to_string())?;

        // Stop existing service if running before replacing the binary
        let svc_name_w = wide(TUNNEL_SERVICE_NAME);
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if !scm.is_null() {
                let svc = OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
                if !svc.is_null() {
                    let mut st: SERVICE_STATUS = zeroed();
                    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
                    let _ = wait_service_stopped(svc, 5000);
                    CloseServiceHandle(svc);
                }
                CloseServiceHandle(scm);
            }
        }

        std::fs::create_dir_all(helper_dir)
            .map_err(|e| format!("Falha ao criar pasta do serviço em {}: {e}", helper_dir.display()))?;

        // Sweep any leftover *.old.exe files from an earlier update before copying
        if let Ok(entries) = std::fs::read_dir(helper_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.ends_with(".old.exe") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }

        // Replace binary cleanly (rename-aside if momentarily locked)
        if let Err(first_err) = std::fs::copy(source_exe, &helper_exe) {
            let old = helper_exe.with_extension("old.exe");
            let _ = std::fs::remove_file(&old);
            if helper_exe.exists() {
                let _ = std::fs::rename(&helper_exe, &old);
            }
            std::fs::copy(source_exe, &helper_exe).map_err(|e2| {
                format!(
                    "Falha ao copiar helper do serviço ({first_err}; retry: {e2})"
                )
            })?;
            let _ = std::fs::remove_file(&old);
        }

        let display_w = wide(TUNNEL_SERVICE_DISPLAY);
        let bin_path_w = wide(&format!("\"{}\" --service", helper_exe.display()));
        let sddl_w = wide(SDDL_TUNNEL_SERVICE);

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
            if scm.is_null() {
                return Err(format!(
                    "Falha ao abrir Gerenciador de Serviços (erro {}).",
                    GetLastError()
                ));
            }
            const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
            let mut svc = null_mut();
            let mut create_err = 0u32;
            for attempt in 0..10 {
                svc = CreateServiceW(
                    scm,
                    svc_name_w.as_ptr(),
                    display_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_DEMAND_START,
                    SERVICE_ERROR_NORMAL,
                    bin_path_w.as_ptr(),
                    null(),
                    null_mut(),
                    null(),
                    null(),
                    null(),
                );
                if !svc.is_null() {
                    break;
                }
                create_err = GetLastError();
                if create_err == ERROR_SERVICE_MARKED_FOR_DELETE && attempt < 9 {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    continue;
                }
                break;
            }
            if svc.is_null() {
                let err = create_err;
                if err == ERROR_SERVICE_EXISTS {
                    svc = OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS);
                    if svc.is_null() {
                        let e2 = GetLastError();
                        CloseServiceHandle(scm);
                        return Err(format!("Falha ao abrir serviço existente (erro {e2})."));
                    }
                    let ok = ChangeServiceConfigW(
                        svc,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL,
                        bin_path_w.as_ptr(),
                        null(),
                        null_mut(),
                        null(),
                        null(),
                        null(),
                        display_w.as_ptr(),
                    );
                    if ok == 0 {
                        let e2 = GetLastError();
                        CloseServiceHandle(svc);
                        CloseServiceHandle(scm);
                        return Err(format!("Falha ao atualizar serviço (erro {e2})."));
                    }
                } else {
                    CloseServiceHandle(scm);
                    return Err(format!("Falha ao criar serviço sob demanda (erro {err})."));
                }
            }

            // Apply restrictive DACL allowing interactive users ONLY Start/Stop/Query
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                let err = GetLastError();
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(format!("Falha ao preparar permissão do serviço (erro {err})."));
            }
            let sec_ok = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd);
            let sec_err = if sec_ok == 0 { GetLastError() } else { 0 };
            LocalFree(sd as _);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if sec_ok == 0 {
                return Err(format!(
                    "Falha ao aplicar permissão do serviço (erro {sec_err})."
                ));
            }
        }
        Ok(())
    }

    pub fn uninstall_tunnel_service() -> Result<(), String> {
        let svc_name_w = wide(TUNNEL_SERVICE_NAME);
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS);
            if !scm.is_null() {
                let svc = OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_ALL_ACCESS);
                if !svc.is_null() {
                    let mut st: SERVICE_STATUS = zeroed();
                    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
                    let _ = wait_service_stopped(svc, 5000);
                    let _ = DeleteService(svc);
                    CloseServiceHandle(svc);
                }
                CloseServiceHandle(scm);
            }
        }
        let helper_exe = helper_service_exe_path();
        if let Some(dir) = helper_exe.parent()
            && dir.exists()
        {
            let _ = std::fs::remove_file(&helper_exe);
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }

    pub fn stop_tunnel_service() -> bool {
        let svc_name_w = wide(TUNNEL_SERVICE_NAME);
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            let svc = OpenServiceW(scm, svc_name_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return false;
            }
            let mut st: SERVICE_STATUS = zeroed();
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_START_PENDING {
                let wait_start = std::time::Instant::now();
                let limit = std::time::Duration::from_millis(2000);
                while wait_start.elapsed() < limit {
                    std::thread::sleep(std::time::Duration::from_millis(60));
                    if QueryServiceStatus(svc, &mut st) == 0
                        || st.dwCurrentState != SERVICE_START_PENDING
                    {
                        break;
                    }
                }
            }
            if st.dwCurrentState == SERVICE_STOPPED {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return true;
            }
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let stopped = wait_service_stopped(svc, 5000);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            stopped
        }
    }

    fn is_pid_in_toolhelp_snapshot(pid: u32) -> bool {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return false;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut found = false;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == pid {
                        found = true;
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }

    pub fn start_tunnel_service(args: &[String]) -> Result<(), String> {
        let svc_name_w = wide(TUNNEL_SERVICE_NAME);
        let arg_bufs: Vec<Vec<u16>> = args.iter().map(|a| wide(a)).collect();
        let arg_ptrs: Vec<*const u16> = arg_bufs.iter().map(|b| b.as_ptr()).collect();

        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(format!(
                    "Falha ao conectar ao Gerenciador de Serviços (erro {}).",
                    GetLastError()
                ));
            }
            let svc = OpenServiceW(
                scm,
                svc_name_w.as_ptr(),
                SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS,
            );
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(format!("Serviço sob demanda indisponível (erro {err})."));
            }

            // Wait briefly if a previous session is still finishing stop
            let mut st: SERVICE_STATUS = zeroed();
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_STOP_PENDING {
                let _ = wait_service_stopped(svc, 3000);
            }

            let mut ok = StartServiceW(
                svc,
                arg_ptrs.len() as u32,
                if arg_ptrs.is_empty() {
                    null()
                } else {
                    arg_ptrs.as_ptr()
                },
            );
            let mut err = if ok == 0 { GetLastError() } else { 0 };
            if ok == 0 && err == ERROR_SERVICE_ALREADY_RUNNING {
                let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
                if wait_service_stopped(svc, 4000) {
                    ok = StartServiceW(
                        svc,
                        arg_ptrs.len() as u32,
                        if arg_ptrs.is_empty() {
                            null()
                        } else {
                            arg_ptrs.as_ptr()
                        },
                    );
                    err = if ok == 0 { GetLastError() } else { 0 };
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return Err(format!("Falha ao iniciar serviço sob demanda (erro {err})."));
            }
        }
        Ok(())
    }

    pub fn enumerate_processes_by_name(image_name: &str) -> Vec<(u32, Option<PathBuf>)> {
        snapshot_processes_by_names(&[image_name])
            .into_iter()
            .map(|(_, pid, path)| (pid, path))
            .collect()
    }

    /// Single Toolhelp32 snapshot pass matching multiple executable image names.
    pub fn snapshot_processes_by_names(targets: &[&str]) -> Vec<(String, u32, Option<PathBuf>)> {
        let mut out = Vec::new();
        if targets.is_empty() {
            return out;
        }
        let lowered: Vec<String> = targets.iter().map(|t| t.to_ascii_lowercase()).collect();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return out;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID != 0 {
                        let name = utf16_z_to_string(&entry.szExeFile);
                        let name_lc = name.to_ascii_lowercase();
                        if let Some(matched) = lowered.iter().find(|t| **t == name_lc) {
                            let path = query_image_path_for_pid(entry.th32ProcessID);
                            out.push((matched.clone(), entry.th32ProcessID, path));
                        }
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
                // SYSTEM-owned processes (like wiresock-client.exe started by our on-demand service)
                // return ERROR_ACCESS_DENIED to unprivileged OpenProcess; check Toolhelp32 snapshot instead.
                if GetLastError() == ERROR_ACCESS_DENIED {
                    return is_pid_in_toolhelp_snapshot(pid);
                }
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
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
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
            let info = std::ptr::read_unaligned(ptr as *const VsFixedFileInfo);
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
        if let Ok(guard) = cache.lock()
            && let Some(hit) = guard.get(&key)
        {
            return hit.clone();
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

    /// Lightweight status-only service query (skips QueryServiceConfigW / registry RPC).
    pub fn query_service_status_fast(name: &str) -> ServiceQueryResult {
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return ServiceQueryResult::Missing;
            }
            let name_w = wide(name);
            let svc = OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return ServiceQueryResult::Missing;
            }
            let mut status: SERVICE_STATUS = zeroed();
            let ok = QueryServiceStatus(svc, &mut status);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return ServiceQueryResult::Missing;
            }
            match status.dwCurrentState {
                SERVICE_RUNNING => ServiceQueryResult::Running { binary_path: None },
                SERVICE_STOPPED => ServiceQueryResult::Stopped { binary_path: None },
                other => ServiceQueryResult::Other {
                    state: other,
                    binary_path: None,
                },
            }
        }
    }

    pub fn is_service_running_fast(name: &str) -> bool {
        matches!(
            query_service_status_fast(name),
            ServiceQueryResult::Running { .. }
        )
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
                let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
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
        let mut reply_buf = vec![0u64; (reply_size as usize).div_ceil(8)];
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

    pub fn icmp_probe_df_ipv4(
        ip: Ipv4Addr,
        payload_len: usize,
        timeout_ms: u32,
    ) -> crate::win32::IcmpDfProbe {
        const IP_FLAG_DF: u8 = 0x02;
        const IP_PACKET_TOO_BIG: u32 = 11_009;
        let payload = vec![0x5Au8; payload_len.clamp(32, 1472)];
        let dest = u32::from_ne_bytes(ip.octets());
        let opts = IpOptionInformation {
            ttl: 128,
            tos: 0,
            flags: IP_FLAG_DF,
            options_size: 0,
            options_data: null_mut(),
        };
        let reply_size = (size_of::<IcmpEchoReply>() + payload.len() + 64) as u32;
        let mut reply_buf = vec![0u64; (reply_size as usize).div_ceil(8)];
        unsafe {
            let handle = IcmpCreateFile();
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return crate::win32::IcmpDfProbe::Failed;
            }
            let count = IcmpSendEcho(
                handle,
                dest,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                &opts,
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_size,
                timeout_ms.max(100),
            );
            let err = if count == 0 { GetLastError() } else { 0 };
            IcmpCloseHandle(handle);
            if count == 0 {
                return if err == IP_PACKET_TOO_BIG {
                    crate::win32::IcmpDfProbe::PacketTooBig
                } else {
                    crate::win32::IcmpDfProbe::Failed
                };
            }
            let reply = &*(reply_buf.as_ptr() as *const IcmpEchoReply);
            match reply.status {
                0 => crate::win32::IcmpDfProbe::Success(reply.round_trip_time.max(1)),
                IP_PACKET_TOO_BIG => crate::win32::IcmpDfProbe::PacketTooBig,
                _ => crate::win32::IcmpDfProbe::Failed,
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

    /// Walks `path` and all existing ancestors; returns true if any existing component is a reparse point/junction.
    pub fn has_reparse_point_in_ancestors(path: &Path) -> bool {
        for anc in path.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if is_reparse_point(anc) {
                return true;
            }
        }
        false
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
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                null_mut(),
                null_mut(),
                &mut bytes,
            );
            if status != 0 || !(2..=65_536).contains(&bytes) {
                return None;
            }
            let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
            let status = RegGetValueW(
                hive,
                sub_w.as_ptr(),
                val_ptr,
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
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

    pub fn watch_dir_changes(dir: &Path) -> Option<isize> {
        use windows_sys::Win32::Storage::FileSystem::{
            FindFirstChangeNotificationW, FILE_NOTIFY_CHANGE_FILE_NAME,
            FILE_NOTIFY_CHANGE_LAST_WRITE,
        };
        let dir_w = wide(&dir.to_string_lossy());
        let h = unsafe {
            FindFirstChangeNotificationW(
                dir_w.as_ptr(),
                FALSE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE,
            )
        };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(h as isize)
        }
    }

    pub fn reset_dir_watch(raw: isize) -> bool {
        use windows_sys::Win32::Storage::FileSystem::FindNextChangeNotification;
        if raw == 0 || raw == INVALID_HANDLE_VALUE as isize {
            return false;
        }
        unsafe { FindNextChangeNotification(raw as HANDLE) != 0 }
    }

    pub fn close_dir_watch(raw: isize) {
        use windows_sys::Win32::Storage::FileSystem::FindCloseChangeNotification;
        if raw != 0 && raw != INVALID_HANDLE_VALUE as isize {
            unsafe {
                let _ = FindCloseChangeNotification(raw as HANDLE);
            }
        }
    }

    pub fn set_console_utf8() {
        unsafe {
            let _ = windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
        }
    }

    pub fn query_process_connected_udp_ipv4(pids: &[u32]) -> Vec<Ipv4Addr> {
        use std::os::windows::process::CommandExt;
        if pids.is_empty() {
            return Vec::new();
        }
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let netstat = PathBuf::from(sys_root).join("System32").join("netstat.exe");
        let Ok(out) = std::process::Command::new(netstat)
            .args(["-ano", "-p", "UDP"])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let text = String::from_utf8_lossy(&out.stdout);
        crate::win32::parse_netstat_udp_remote_ipv4(&text, pids)
    }

    pub fn wait_any_handle(handles: &[isize], timeout_ms: u32) -> Option<usize> {
        use windows_sys::Win32::System::Threading::WaitForMultipleObjects;
        let ptrs: Vec<HANDLE> = handles
            .iter()
            .copied()
            .filter(|&h| h != 0 && h != INVALID_HANDLE_VALUE as isize)
            .map(|h| h as HANDLE)
            .collect();
        if ptrs.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
            return None;
        }
        let res = unsafe { WaitForMultipleObjects(ptrs.len() as u32, ptrs.as_ptr(), FALSE, timeout_ms) };
        if res < (ptrs.len() as u32) {
            Some(res as usize)
        } else {
            None
        }
    }

    pub fn wait_handle_exit_code(handle: isize, timeout_ms: u32) -> Option<i32> {
        if handle == 0 {
            return None;
        }
        unsafe {
            let wait = WaitForSingleObject(handle as HANDLE, timeout_ms);
            if wait != WAIT_OBJECT_0 {
                return None;
            }
            let mut code: u32 = 0;
            if GetExitCodeProcess(handle as HANDLE, &mut code) != 0 {
                Some(code as i32)
            } else {
                None
            }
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

    struct UxThemeFns {
        set_preferred_app_mode: Option<unsafe extern "system" fn(i32) -> i32>,
        flush_menu_themes: Option<unsafe extern "system" fn()>,
        allow_dark_mode_for_window: Option<
            unsafe extern "system" fn(windows_sys::Win32::Foundation::HWND, i32) -> i32,
        >,
    }

    fn uxtheme() -> &'static UxThemeFns {
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        static UX: OnceLock<UxThemeFns> = OnceLock::new();
        UX.get_or_init(|| unsafe {
            let dll = wide("uxtheme.dll");
            let hmod = LoadLibraryW(dll.as_ptr());
            if hmod.is_null() {
                return UxThemeFns {
                    set_preferred_app_mode: None,
                    flush_menu_themes: None,
                    allow_dark_mode_for_window: None,
                };
            }
            let set_preferred_app_mode = GetProcAddress(hmod, 135usize as *const u8)
                .map(|p| std::mem::transmute(p));
            let flush_menu_themes = GetProcAddress(hmod, 136usize as *const u8)
                .map(|p| std::mem::transmute(p));
            let allow_dark_mode_for_window = GetProcAddress(hmod, 133usize as *const u8)
                .map(|p| std::mem::transmute(p));
            UxThemeFns {
                set_preferred_app_mode,
                flush_menu_themes,
                allow_dark_mode_for_window,
            }
        })
    }

    /// Calls undocumented Windows 10/11 `uxtheme.dll` ordinals (`SetPreferredAppMode` #135,
    /// `FlushMenuThemes` #136) so native Win32 popup menus (tray menu, system menu, file dialogs)
    /// always render in dark mode regardless of the user's Windows theme.
    pub fn enable_dark_mode_app() {
        let ux = uxtheme();
        unsafe {
            if let Some(f) = ux.set_preferred_app_mode {
                let _ = f(2); // ForceDark
            }
            if let Some(f) = ux.flush_menu_themes {
                f();
            }
        }
    }

    pub fn flush_menu_themes() {
        if let Some(f) = uxtheme().flush_menu_themes {
            unsafe { f() };
        }
    }

    pub fn allow_dark_mode_for_window(hwnd: isize) {
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        if hwnd == 0 {
            return;
        }
        let h = hwnd as windows_sys::Win32::Foundation::HWND;
        unsafe {
            if let Some(f) = uxtheme().allow_dark_mode_for_window {
                let _ = f(h, 1);
            }
            let dark: u32 = 1;
            let hr = DwmSetWindowAttribute(
                h,
                20, // DWMWA_USE_IMMERSIVE_DARK_MODE
                (&dark as *const u32).cast(),
                size_of::<u32>() as u32,
            );
            if hr != 0 {
                let _ = DwmSetWindowAttribute(
                    h,
                    19, // Windows 10 1809-1909 fallback
                    (&dark as *const u32).cast(),
                    size_of::<u32>() as u32,
                );
            }
        }
    }

    pub fn allow_uipi_window_messages(hwnd: isize, msgs: &[u32]) {
        const MSGFLT_ALLOW: u32 = 1;
        #[link(name = "user32")]
        unsafe extern "system" {
            fn ChangeWindowMessageFilterEx(
                hwnd: windows_sys::Win32::Foundation::HWND,
                message: u32,
                action: u32,
                p_change_filter_struct: *mut c_void,
            ) -> i32;
        }
        if hwnd == 0 || msgs.is_empty() {
            return;
        }
        let h = hwnd as windows_sys::Win32::Foundation::HWND;
        for &msg in msgs {
            unsafe {
                let _ = ChangeWindowMessageFilterEx(h, msg, MSGFLT_ALLOW, null_mut());
            }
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
    pub fn snapshot_processes_by_names(_targets: &[&str]) -> Vec<(String, u32, Option<PathBuf>)> {
        Vec::new()
    }
    pub fn best_interface_mtu_ipv4(_ip: Ipv4Addr) -> Option<u32> {
        None
    }
    pub fn query_service_status_fast(_name: &str) -> ServiceQueryResult {
        ServiceQueryResult::Missing
    }
    pub fn is_service_running_fast(_name: &str) -> bool {
        false
    }
    pub fn has_reparse_point_in_ancestors(_path: &Path) -> bool {
        false
    }
    pub fn watch_dir_changes(_dir: &Path) -> Option<isize> {
        None
    }
    pub fn reset_dir_watch(_raw: isize) -> bool {
        false
    }
    pub fn close_dir_watch(_raw: isize) {}
    pub fn set_console_utf8() {}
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
    pub fn icmp_probe_df_ipv4(
        _ip: Ipv4Addr,
        _payload_len: usize,
        _timeout_ms: u32,
    ) -> crate::win32::IcmpDfProbe {
        crate::win32::IcmpDfProbe::Failed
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
    pub fn wait_handle_exit_code(_handle: isize, timeout_ms: u32) -> Option<i32> {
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
    pub fn enable_dark_mode_app() {}
    pub fn flush_menu_themes() {}
    pub fn allow_dark_mode_for_window(_hwnd: isize) {}
    pub const TUNNEL_SERVICE_NAME: &str = "GoLiveRustCordTunnel";
    pub fn query_process_image_path(_pid: u32) -> Option<PathBuf> {
        None
    }
    pub fn helper_service_exe_path() -> PathBuf {
        PathBuf::from(r"C:\Program Files\GoLiveRustCord\GoLiveRustCord-Helper.exe")
    }
    pub fn is_tunnel_service_installed() -> bool {
        false
    }
    pub fn install_tunnel_service(_source_exe: &Path) -> Result<(), String> {
        Err("non-windows".into())
    }
    pub fn uninstall_tunnel_service() -> Result<(), String> {
        Err("non-windows".into())
    }
    pub fn start_tunnel_service(_args: &[String]) -> Result<(), String> {
        Err("non-windows".into())
    }
    pub fn stop_tunnel_service() -> bool {
        false
    }
    pub fn allow_uipi_window_messages(_hwnd: isize, _msgs: &[u32]) {}
    pub fn clear_orphan_tunnel_routes() -> bool {
        false
    }
    pub fn query_process_command_line(_pid: u32) -> Option<String> {
        None
    }
    pub fn query_process_connected_udp_ipv4(_pids: &[u32]) -> Vec<Ipv4Addr> {
        Vec::new()
    }
}

pub fn parse_netstat_udp_remote_ipv4(output: &str, pids: &[u32]) -> Vec<std::net::Ipv4Addr> {
    if pids.is_empty() {
        return Vec::new();
    }
    let mut ips = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].eq_ignore_ascii_case("UDP") {
            continue;
        }
        let Ok(pid) = parts[parts.len() - 1].parse::<u32>() else {
            continue;
        };
        if !pids.contains(&pid) {
            continue;
        }
        let remote = parts[2];
        if remote == "*:*" || remote.starts_with('[') || remote.matches(':').count() != 1 {
            continue;
        }
        let Some((ip_str, _)) = remote.split_once(':') else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        let oct = ip.octets();
        let is_cgnat = oct[0] == 100 && (oct[1] & 0xC0) == 64;
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation()
            || is_cgnat
        {
            continue;
        }
        ips.push(ip);
    }
    ips.sort_unstable();
    ips.dedup();
    ips
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcmpDfProbe {
    Success(u32),
    PacketTooBig,
    Failed,
}

pub fn is_tunnel_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("protun") || lower.contains("wiresock") || lower.contains("wireguard")
}

#[cfg(not(windows))]
pub use stub::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_current_and_invalid_pids() {
        assert!(is_pid_running(std::process::id()));
        assert!(!is_pid_running(0));
        assert!(!is_pid_running(u32::MAX - 3));
    }

    #[test]
    fn classifies_tunnel_adapter_names() {
        assert!(is_tunnel_adapter_name("WireSock Virtual Adapter"));
        assert!(is_tunnel_adapter_name("ProTUN"));
        assert!(is_tunnel_adapter_name("WireGuard Tunnel"));
        assert!(!is_tunnel_adapter_name("Ethernet"));
        assert!(!is_tunnel_adapter_name("Wi-Fi"));
        assert!(!is_tunnel_adapter_name("Loopback Pseudo-Interface"));
    }

    #[cfg(windows)]
    #[test]
    fn queries_current_process_command_line_natively() {
        let cmd = query_process_command_line(std::process::id());
        assert!(cmd.is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn parses_netstat_udp_remote_ipv4_filters_pid_and_non_public() {
        let sample = "\
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  UDP    0.0.0.0:56142          104.29.153.89:19303                    33520
  UDP    0.0.0.0:56143          104.29.153.89:19304                    33520
  UDP    0.0.0.0:5353           *:*                                    33520
  UDP    [::]:5353              [::]:*                                 33520
  UDP    0.0.0.0:50000          192.168.1.1:53                         33520
  UDP    0.0.0.0:50001          100.64.0.5:1234                        33520
  UDP    0.0.0.0:50002          127.0.0.1:8125                         33520
  UDP    0.0.0.0:50003          104.29.132.157:19298                   99999
  UDP    0.0.0.0:50004          104.29.135.219:19308                   33520
";
        assert_eq!(
            parse_netstat_udp_remote_ipv4(sample, &[33520]),
            vec![
                std::net::Ipv4Addr::new(104, 29, 135, 219),
                std::net::Ipv4Addr::new(104, 29, 153, 89),
            ]
        );
        assert!(parse_netstat_udp_remote_ipv4(sample, &[]).is_empty());
    }
}
