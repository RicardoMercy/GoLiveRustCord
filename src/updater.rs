//! Pure-WinHTTP instant self-updater modeled after DownLow's 1-click GitHub Releases update UX.
//! Zero extra HTTP/TLS crates: uses Windows native WinHTTP (TLS 1.3, system root CAs, Windows proxy).
//! Atomic in-place `.exe` swap completes in <250 ms without an external installer.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const UPDATE_FEED_URL: &str =
    "https://github.com/RicardoMercy/GoLiveRustCord/releases/latest/download/update.json";
#[cfg(windows)]
const UNINSTALL_REG_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\GoLiveRustCord_is1";

const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MIN_EXE_BYTES: u64 = 100_000;
const MAX_EXE_BYTES: u64 = 100_000_000;
const MAX_REDIRECTS: usize = 5;

const ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpdatePhase {
    Idle = 0,
    Checking = 1,
    Downloading = 2,
    Applying = 3,
    Done = 4,
}

impl UpdatePhase {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => UpdatePhase::Checking,
            2 => UpdatePhase::Downloading,
            3 => UpdatePhase::Applying,
            4 => UpdatePhase::Done,
            _ => UpdatePhase::Idle,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub schema_version: u32,
    pub version: String,
    pub platform: String,
    pub exe_url: String,
    pub sha256: String,
    pub bytes: u64,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub notes: String,
}

#[derive(Clone, Debug)]
pub struct AvailableUpdate {
    pub manifest: UpdateManifest,
}

#[derive(Default)]
pub struct UpdateProgress {
    pub downloaded: AtomicU64,
    pub total: AtomicU64,
    pub phase: AtomicU8,
}

impl UpdateProgress {
    pub fn reset(&self, phase: UpdatePhase, total: u64) {
        self.downloaded.store(0, Ordering::Relaxed);
        self.total.store(total, Ordering::Relaxed);
        self.phase.store(phase as u8, Ordering::Relaxed);
    }

    pub fn phase(&self) -> UpdatePhase {
        UpdatePhase::from_u8(self.phase.load(Ordering::Relaxed))
    }

    pub fn snapshot(&self) -> (u64, u64, UpdatePhase) {
        (
            self.downloaded.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            self.phase(),
        )
    }
}

pub enum UpdateEvent {
    Checked {
        update: Option<Box<AvailableUpdate>>,
        latest_version: String,
        wiresock_latest: Option<crate::wiresock::WireSockReleaseInfo>,
        silent: bool,
    },
    ReadyToRestart {
        new_version: String,
    },
    Failed {
        message: String,
        silent: bool,
    },
}

pub struct UpdateTask {
    cancel: Arc<AtomicBool>,
    pub progress: Arc<UpdateProgress>,
    pending: Option<Receiver<UpdateEvent>>,
    pub available: Option<AvailableUpdate>,
    pub status: String,
    pub is_error: bool,
    pub up_to_date: bool,
    pub just_updated: bool,
    pub silent_active: bool,
    pub check_anim_start: Option<Instant>,
    pub last_checked_version: Option<String>,
    pub wiresock_latest: Option<crate::wiresock::WireSockReleaseInfo>,
}

impl Default for UpdateTask {
    fn default() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(UpdateProgress::default()),
            pending: None,
            available: None,
            status: String::new(),
            is_error: false,
            up_to_date: false,
            just_updated: false,
            silent_active: false,
            check_anim_start: None,
            last_checked_version: None,
            wiresock_latest: None,
        }
    }
}

impl Drop for UpdateTask {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

impl UpdateTask {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn phase(&self) -> UpdatePhase {
        self.progress.phase()
    }

    pub fn mark_just_updated(&mut self) {
        self.just_updated = true;
        self.up_to_date = true;
        self.is_error = false;
        self.available = None;
        self.status = format!("Atualizado para v{CURRENT_VERSION}!");
        self.check_anim_start = Some(Instant::now());
        self.progress.reset(UpdatePhase::Done, 0);
    }

    pub fn cancel(&mut self) {
        if self.phase() == UpdatePhase::Applying {
            return;
        }
        self.cancel.store(true, Ordering::Release);
        self.pending = None;
        self.silent_active = false;
        self.progress.reset(UpdatePhase::Idle, 0);
        if self.available.is_some() {
            self.status = "Atualização cancelada.".into();
        } else {
            self.status.clear();
        }
        self.is_error = false;
    }

    pub fn wiresock_update_available(
        &self,
        installed: Option<(u32, u32, u32, u32)>,
    ) -> Option<&crate::wiresock::WireSockReleaseInfo> {
        let latest = self.wiresock_latest.as_ref()?;
        let cur = installed?;
        if latest.version > cur {
            Some(latest)
        } else {
            None
        }
    }

    pub fn start_check(&mut self, silent: bool) {
        if self.busy() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&self.cancel);
        let progress = Arc::clone(&self.progress);
        progress.reset(UpdatePhase::Checking, 0);
        self.pending = Some(rx);
        self.silent_active = silent;
        self.is_error = false;
        if !silent {
            self.up_to_date = false;
            self.just_updated = false;
            self.check_anim_start = None;
            self.status = "Verificando atualizações…".into();
        }

        thread::spawn(move || {
            let ws_cancel = Arc::clone(&cancel);
            let ws_handle = thread::spawn(move || {
                crate::wiresock::fetch_latest_wiresock_release(&ws_cancel).ok()
            });
            let app_res = check_for_update(&cancel);
            let ws_latest = ws_handle.join().ok().flatten();
            let ev = match app_res {
                Ok((Some(avail), latest)) => UpdateEvent::Checked {
                    update: Some(Box::new(avail)),
                    latest_version: latest,
                    wiresock_latest: ws_latest,
                    silent,
                },
                Ok((None, latest)) => UpdateEvent::Checked {
                    update: None,
                    latest_version: latest,
                    wiresock_latest: ws_latest,
                    silent,
                },
                Err(e) => UpdateEvent::Failed {
                    message: e,
                    silent,
                },
            };
            let _ = tx.send(ev);
        });
    }

    pub fn start_download_and_apply(&mut self) {
        let Some(avail) = self.available.clone() else {
            return;
        };
        if self.busy() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&self.cancel);
        let progress = Arc::clone(&self.progress);
        progress.reset(UpdatePhase::Downloading, avail.manifest.bytes);
        self.pending = Some(rx);
        self.silent_active = false;
        self.is_error = false;
        self.up_to_date = false;
        self.just_updated = false;
        self.check_anim_start = None;
        self.status = format!("Baixando v{}…", avail.manifest.version);

        thread::spawn(move || {
            let ev = match download_and_swap(&avail.manifest, &cancel, &progress) {
                Ok(()) => UpdateEvent::ReadyToRestart {
                    new_version: avail.manifest.version.clone(),
                },
                Err(e) => UpdateEvent::Failed {
                    message: e,
                    silent: false,
                },
            };
            let _ = tx.send(ev);
        });
    }

    /// Returns `Some(true)` if the app must restart immediately into the newly swapped binary.
    pub fn poll(&mut self) -> (bool, bool) {
        let Some(rx) = &self.pending else {
            return (false, false);
        };
        match rx.try_recv() {
            Ok(ev) => {
                self.pending = None;
                self.silent_active = false;
                match ev {
                    UpdateEvent::Checked {
                        update,
                        latest_version,
                        wiresock_latest,
                        silent,
                    } => {
                        self.last_checked_version = Some(latest_version.clone());
                        if wiresock_latest.is_some() {
                            self.wiresock_latest = wiresock_latest;
                        }
                        self.progress.reset(UpdatePhase::Idle, 0);
                        self.is_error = false;
                        if let Some(avail) = update {
                            let avail = *avail;
                            self.status = format!(
                                "Nova versão v{} disponível ({}).",
                                avail.manifest.version,
                                format_bytes(avail.manifest.bytes)
                            );
                            self.up_to_date = false;
                            self.just_updated = false;
                            self.check_anim_start = None;
                            self.available = Some(avail);
                        } else {
                            self.available = None;
                            self.up_to_date = true;
                            self.status = format!("Você está na versão mais recente (v{CURRENT_VERSION}).");
                            if !silent {
                                self.check_anim_start = Some(Instant::now());
                            }
                        }
                        (true, false)
                    }
                    UpdateEvent::ReadyToRestart { new_version } => {
                        self.progress.phase.store(UpdatePhase::Done as u8, Ordering::Relaxed);
                        self.available = None;
                        self.is_error = false;
                        self.status = format!("Reiniciando na v{new_version}…");
                        (true, true)
                    }
                    UpdateEvent::Failed { message, silent } => {
                        self.progress.reset(UpdatePhase::Idle, 0);
                        if !silent {
                            self.is_error = true;
                            self.up_to_date = false;
                            self.status = message;
                        }
                        (true, false)
                    }
                }
            }
            Err(mpsc::TryRecvError::Empty) => (false, false),
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pending = None;
                self.progress.reset(UpdatePhase::Idle, 0);
                if !self.silent_active {
                    self.is_error = true;
                    self.status = "Tarefa de atualização encerrada inesperadamente.".into();
                }
                self.silent_active = false;
                (true, false)
            }
        }
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn auto_check_due(last_utc: Option<&str>, now: DateTime<Utc>) -> bool {
    let Some(raw) = last_utc.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(prev) = raw.parse::<DateTime<Utc>>() else {
        return true;
    };
    (now - prev).num_seconds() >= 12 * 60 * 60
}

pub fn parse_version(v: &str) -> Result<[u64; 4], String> {
    let clean = v.trim().strip_prefix('v').or_else(|| v.trim().strip_prefix('V')).unwrap_or(v.trim());
    if clean.is_empty() || clean.len() > 40 {
        return Err(format!("Versão inválida: {v}"));
    }
    let mut parts = [0u64; 4];
    let mut count = 0usize;
    for seg in clean.split('.') {
        if count >= 4 || seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("Versão inválida: {v}"));
        }
        parts[count] = seg.parse::<u64>().map_err(|_| format!("Versão inválida: {v}"))?;
        count += 1;
    }
    if count < 2 {
        return Err(format!("Versão inválida: {v}"));
    }
    Ok(parts)
}

pub fn is_newer_version(candidate: &str, current: &str) -> Result<bool, String> {
    Ok(parse_version(candidate)? > parse_version(current)?)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedHttpsUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn host_matches_allowlist(host_lc: &str, allowed: &[&str]) -> bool {
    allowed.iter().any(|entry| {
        let e = entry.to_ascii_lowercase();
        host_lc == e || host_lc.ends_with(&format!(".{e}"))
    })
}

fn parse_and_validate_url(raw: &str) -> Result<ParsedHttpsUrl, String> {
    parse_and_validate_url_with_hosts(raw, ALLOWED_HOSTS)
}

fn parse_and_validate_url_with_hosts(raw: &str, allowed_hosts: &[&str]) -> Result<ParsedHttpsUrl, String> {
    if raw.len() > 2048 || raw.chars().any(|c| c.is_control()) {
        return Err("URL de atualização inválida.".into());
    }
    let rest = raw
        .strip_prefix("https://")
        .ok_or_else(|| "URL de atualização precisa usar HTTPS.".to_string())?;
    if rest.contains('#') {
        return Err("URL de atualização não pode conter fragmentos.".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("URL de atualização não pode conter credenciais.".into());
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            let port = p.parse::<u16>().map_err(|_| "Porta HTTPS inválida.".to_string())?;
            if port != 443 {
                return Err("Porta de atualização não permitida.".into());
            }
            (h, port)
        }
        None => (authority, 443),
    };
    let host_lc = host.to_ascii_lowercase();
    if !host_matches_allowlist(&host_lc, allowed_hosts) {
        return Err(format!("Host não autorizado: {host_lc}"));
    }
    Ok(ParsedHttpsUrl {
        host: host_lc,
        port,
        path_and_query: path.to_string(),
    })
}

fn resolve_redirect(base: &ParsedHttpsUrl, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.starts_with("https://") {
        Ok(loc.to_string())
    } else if loc.starts_with("//") {
        Ok(format!("https:{loc}"))
    } else if loc.starts_with('/') {
        Ok(format!("https://{}{}", base.host, loc))
    } else {
        Err("Redirecionamento de atualização inválido.".into())
    }
}

pub fn validate_manifest(bytes: &[u8]) -> Result<UpdateManifest, String> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST_BYTES {
        return Err("Tamanho inválido do manifesto update.json.".into());
    }
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let m: UpdateManifest = serde_json::from_slice(clean)
        .map_err(|e| format!("Manifesto update.json inválido: {e}"))?;
    if m.schema_version != 1 {
        return Err(format!("schemaVersion não suportado: {}", m.schema_version));
    }
    if m.platform != "win-x64" {
        return Err(format!("Plataforma não suportada: {}", m.platform));
    }
    let _ = parse_version(&m.version)?;
    let _ = parse_and_validate_url(&m.exe_url)?;
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA-256 inválido no manifesto.".into());
    }
    if !(MIN_EXE_BYTES..=MAX_EXE_BYTES).contains(&m.bytes) {
        return Err(format!("Tamanho do executável fora do limite: {} bytes", m.bytes));
    }
    Ok(UpdateManifest {
        sha256: m.sha256.to_ascii_lowercase(),
        ..m
    })
}

fn check_cancelled(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Acquire) {
        Err("Atualização cancelada.".into())
    } else {
        Ok(())
    }
}

pub fn check_for_update(cancel: &AtomicBool) -> Result<(Option<AvailableUpdate>, String), String> {
    let ts = Utc::now().timestamp();
    let url = format!("{UPDATE_FEED_URL}?t={ts}");
    let mut body = Vec::new();
    http_get_stream(&url, cancel, 20, MAX_MANIFEST_BYTES as u64, |chunk| {
        if body.len() + chunk.len() > MAX_MANIFEST_BYTES {
            return Err("Manifesto update.json excede o limite.".into());
        }
        body.extend_from_slice(chunk);
        Ok(())
    })?;
    let manifest = validate_manifest(&body)?;
    let latest = manifest.version.clone();
    let newer = is_newer_version(&manifest.version, CURRENT_VERSION)?;
    if newer {
        Ok((Some(AvailableUpdate { manifest }), latest))
    } else {
        Ok((None, latest))
    }
}

fn sha256_file(path: &Path) -> Result<(String, u64, [u8; 2]), String> {
    let mut f = fs::File::open(path).map_err(|e| format!("Falha ao abrir arquivo: {e}"))?;
    let mut magic = [0u8; 2];
    let mut got_magic = 0usize;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("Erro lendo arquivo: {e}"))?;
        if n == 0 {
            break;
        }
        if got_magic < 2 {
            let take = (2 - got_magic).min(n);
            magic[got_magic..got_magic + take].copy_from_slice(&buf[..take]);
            got_magic += take;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((format!("{:x}", hasher.finalize()), total, magic))
}

/// Atomically swaps `current_exe` with `staged_exe` in the same directory.
/// On Windows, renaming a running `.exe` is supported and atomic on NTFS.
pub fn atomic_swap_exe(current_exe: &Path, staged_exe: &Path, expected_sha256: &str) -> Result<(), String> {
    let (hash, _size, magic) = sha256_file(staged_exe)?;
    if &magic != b"MZ" {
        return Err("Arquivo baixado não é um executável Windows válido (MZ).".into());
    }
    if !hash.eq_ignore_ascii_case(expected_sha256) {
        return Err("Falha na verificação SHA-256 do executável.".into());
    }
    let dir = current_exe
        .parent()
        .ok_or_else(|| "Pasta do executável inválida.".to_string())?;
    let backup = dir.join(format!(".GoLiveRustCord-old-{}.exe", std::process::id()));
    let _ = fs::remove_file(&backup);

    fs::rename(current_exe, &backup)
        .map_err(|e| format!("Sem permissão para substituir o executável atual: {e}"))?;

    if let Err(e) = fs::rename(staged_exe, current_exe) {
        // Roll back immediately
        let _ = fs::rename(&backup, current_exe);
        return Err(format!("Falha ao aplicar novo executável (revertido): {e}"));
    }
    Ok(())
}

fn download_and_swap(
    manifest: &UpdateManifest,
    cancel: &AtomicBool,
    progress: &UpdateProgress,
) -> Result<(), String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Não foi possível localizar o executável atual: {e}"))?;
    let dir = current_exe
        .parent()
        .ok_or_else(|| "Pasta do executável inválida.".to_string())?;

    // Check write permission before downloading
    let probe_path = dir.join(format!(".GoLiveRustCord-write-test-{}", std::process::id()));
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_path)
        .map_err(|_| "Esta pasta não permite escrita. Mova o .exe para uma pasta do usuário ou baixe pelo GitHub.".to_string())?;
    let _ = fs::remove_file(&probe_path);

    let staged_path = dir.join(format!(".GoLiveRustCord-update-{}.tmp", std::process::id()));
    let _ = fs::remove_file(&staged_path);

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&staged_path)
        .map_err(|e| format!("Falha ao criar arquivo temporário: {e}"))?;

    let mut hasher = Sha256::new();
    let mut total_written = 0u64;
    let mut magic = [0u8; 2];
    let mut magic_len = 0usize;

    progress.reset(UpdatePhase::Downloading, manifest.bytes);
    let dl_result = http_get_stream(
        &manifest.exe_url,
        cancel,
        180,
        manifest.bytes,
        |chunk| {
            let next_total = total_written + chunk.len() as u64;
            if next_total > manifest.bytes {
                return Err("Executável baixado maior que o esperado no manifesto.".into());
            }
            if magic_len < 2 {
                let take = (2 - magic_len).min(chunk.len());
                magic[magic_len..magic_len + take].copy_from_slice(&chunk[..take]);
                magic_len += take;
                if magic_len == 2 && &magic != b"MZ" {
                    return Err("Download não é um executável Windows válido.".into());
                }
            }
            file.write_all(chunk)
                .map_err(|e| format!("Erro gravando atualização: {e}"))?;
            hasher.update(chunk);
            total_written = next_total;
            progress.downloaded.store(total_written, Ordering::Relaxed);
            Ok(())
        },
    )
    .and_then(|_| {
        file.sync_all()
            .map_err(|e| format!("Erro ao finalizar arquivo no disco: {e}"))
    })
    .and_then(|_| check_cancelled(cancel));

    drop(file);
    if let Err(e) = dl_result {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }

    let got_hash = format!("{:x}", hasher.finalize());
    if total_written != manifest.bytes || !got_hash.eq_ignore_ascii_case(&manifest.sha256) {
        let _ = fs::remove_file(&staged_path);
        return Err("Falha de integridade SHA-256 no download. Atualização abortada.".into());
    }

    progress.phase.store(UpdatePhase::Applying as u8, Ordering::Relaxed);
    if let Err(e) = atomic_swap_exe(&current_exe, &staged_path, &manifest.sha256) {
        let _ = fs::remove_file(&staged_path);
        return Err(e);
    }
    sync_uninstall_display_version(&manifest.version);
    Ok(())
}

/// If installed via the Inno Setup per-user installer, keep Windows Settings -> Installed Apps
/// `DisplayVersion` and `DisplayName` in sync after an instant in-place 1-click update.
fn sync_uninstall_display_version(version: &str) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
        if let Some(dn) =
            crate::win32::read_registry_sz(HKEY_CURRENT_USER, UNINSTALL_REG_SUBKEY, "DisplayName")
        {
            let _ = crate::win32::write_registry_sz(
                HKEY_CURRENT_USER,
                UNINSTALL_REG_SUBKEY,
                "DisplayVersion",
                version,
            );
            if dn.starts_with("GoLive RustCord") && dn != "GoLive RustCord" {
                let _ = crate::win32::write_registry_sz(
                    HKEY_CURRENT_USER,
                    UNINSTALL_REG_SUBKEY,
                    "DisplayName",
                    "GoLive RustCord",
                );
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = version;
    }
}

/// After an in-place 1-click update (`--post-update`), refreshes `GoLiveRustCord-Helper.exe`
/// in Program Files if its PE version lags behind the running app binary.
pub fn sync_helper_service_if_outdated() {
    #[cfg(windows)]
    {
        if !crate::win32::is_tunnel_service_installed() {
            return;
        }
        let Ok(current_exe) = std::env::current_exe() else {
            return;
        };
        let helper_exe = crate::win32::helper_service_exe_path();
        let cur_ver = crate::win32::read_pe_file_version(&current_exe);
        let helper_ver = crate::win32::read_pe_file_version(&helper_exe);
        if cur_ver.is_some() && cur_ver != helper_ver {
            if let Ok(Some(h)) =
                crate::win32::shell_execute_runas(&current_exe, "--install-service")
            {
                let _ = crate::win32::wait_handle_exit_code(h, 20_000);
                crate::win32::close_handle(h);
            }
        }
    }
}

/// Cleans up leftover `.GoLiveRustCord-old-*.exe` and `.GoLiveRustCord-update-*.tmp` files
/// in the executable directory (e.g. immediately after an atomic update restart).
pub fn cleanup_old_binaries() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    cleanup_old_binaries_in(dir, 10);
}

pub fn cleanup_old_binaries_in(dir: &Path, max_retries: usize) {
    for attempt in 0..max_retries {
        let mut remaining = false;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".GoLiveRustCord-old-")
                    || name.starts_with(".GoLiveRustCord-update-")
                    || name.starts_with(".GoLiveRustCord-write-test-")
                {
                    if fs::remove_file(entry.path()).is_err() {
                        remaining = true;
                    }
                }
            }
        }
        if !remaining {
            break;
        }
        if attempt + 1 < max_retries {
            thread::sleep(Duration::from_millis(120));
        }
    }
}

#[cfg(windows)]
pub fn https_get_stream_with_hosts<F, P>(
    initial_url: &str,
    allowed_suffixes: &[&str],
    cancel: &AtomicBool,
    timeout_secs: u64,
    mut on_progress: P,
    mut on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
    P: FnMut(u64, Option<u64>),
{
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::*;

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let mut current_url = initial_url.to_string();
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let ua = crate::win32::wide(&format!("GoLiveRustCord/{CURRENT_VERSION}"));

    let session = unsafe {
        WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    };
    if session.is_null() {
        return Err("Falha ao inicializar WinHTTP.".into());
    }
    let _session_guard = HandleGuard(session);

    let timeout_ms = (timeout_secs.min(60) * 1000) as i32;
    unsafe {
        WinHttpSetTimeouts(session, 10_000, 10_000, 15_000, timeout_ms);
    }

    for _hop in 0..=MAX_REDIRECTS {
        check_cancelled(cancel)?;
        if Instant::now() > deadline {
            return Err("Tempo esgotado durante o download.".into());
        }
        let parsed = parse_and_validate_url_with_hosts(&current_url, allowed_suffixes)?;
        let host_w = crate::win32::wide(&parsed.host);
        let path_w = crate::win32::wide(&parsed.path_and_query);

        let conn = unsafe { WinHttpConnect(session, host_w.as_ptr(), parsed.port, 0) };
        if conn.is_null() {
            return Err(format!("Não foi possível conectar a {}.", parsed.host));
        }
        let _conn_guard = HandleGuard(conn);

        let verb_w = crate::win32::wide("GET");
        let req = unsafe {
            WinHttpOpenRequest(
                conn,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if req.is_null() {
            return Err("Falha ao criar requisição HTTPS.".into());
        }
        let _req_guard = HandleGuard(req);

        // Disable automatic redirects so every hop is strictly validated against allowed_suffixes + HTTPS
        let disable_redirects: u32 = WINHTTP_DISABLE_REDIRECTS;
        unsafe {
            WinHttpSetOption(
                req,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&disable_redirects as *const u32).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }

        let headers_w = crate::win32::wide("Cache-Control: no-cache\r\nPragma: no-cache\r\n");
        let sent = unsafe {
            WinHttpSendRequest(
                req,
                headers_w.as_ptr(),
                headers_w.len().saturating_sub(1) as u32,
                null(),
                0,
                0,
                0,
            )
        };
        if sent == 0 {
            return Err(format!("Falha de rede ao conectar em {}.", parsed.host));
        }
        let recv = unsafe { WinHttpReceiveResponse(req, null_mut()) };
        if recv == 0 {
            return Err(format!("Sem resposta de {}.", parsed.host));
        }

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let ok_status = unsafe {
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                null_mut(),
            )
        };
        if ok_status == 0 {
            return Err("Falha ao ler status HTTP.".into());
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            let mut loc_buf = vec![0u16; 2048];
            let mut loc_bytes = (loc_buf.len() * 2) as u32;
            let ok_loc = unsafe {
                WinHttpQueryHeaders(
                    req,
                    WINHTTP_QUERY_LOCATION,
                    null(),
                    loc_buf.as_mut_ptr().cast(),
                    &mut loc_bytes,
                    null_mut(),
                )
            };
            if ok_loc == 0 {
                return Err("Redirecionamento HTTP sem cabeçalho Location.".into());
            }
            let u16_len = (loc_bytes as usize / 2).min(loc_buf.len());
            let loc = String::from_utf16_lossy(&loc_buf[..u16_len]);
            current_url = resolve_redirect(&parsed, loc.trim_end_matches('\0'))?;
            continue;
        }

        if status_code != 200 {
            return Err(format!("Servidor retornou HTTP {status_code}."));
        }

        let mut cl_buf = [0u16; 32];
        let mut cl_bytes = (cl_buf.len() * 2) as u32;
        let total_opt = unsafe {
            let ok_cl = WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_CONTENT_LENGTH,
                null(),
                cl_buf.as_mut_ptr().cast(),
                &mut cl_bytes,
                null_mut(),
            );
            if ok_cl != 0 {
                let u16_len = (cl_bytes as usize / 2).min(cl_buf.len());
                String::from_utf16_lossy(&cl_buf[..u16_len])
                    .trim_end_matches('\0')
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n > 0)
            } else {
                None
            }
        };

        let mut downloaded = 0u64;
        on_progress(0, total_opt);
        let mut buf = vec![0u8; 65536];
        loop {
            check_cancelled(cancel)?;
            if Instant::now() > deadline {
                return Err("Tempo esgotado durante o download.".into());
            }
            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                WinHttpReadData(
                    req,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut bytes_read,
                )
            };
            if ok == 0 {
                return Err("Erro ao ler dados do download.".into());
            }
            if bytes_read == 0 {
                return Ok(());
            }
            downloaded += bytes_read as u64;
            on_chunk(&buf[..bytes_read as usize])?;
            on_progress(downloaded, total_opt);
        }
    }

    Err("Muitos redirecionamentos ao baixar arquivo.".into())
}

#[cfg(not(windows))]
pub fn https_get_stream_with_hosts<F, P>(
    _initial_url: &str,
    _allowed_suffixes: &[&str],
    _cancel: &AtomicBool,
    _timeout_secs: u64,
    _on_progress: P,
    _on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
    P: FnMut(u64, Option<u64>),
{
    Err("Download via WinHTTP disponível apenas no Windows.".into())
}

#[cfg(windows)]
fn http_get_stream<F>(
    initial_url: &str,
    cancel: &AtomicBool,
    timeout_secs: u64,
    _expected_max: u64,
    on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    https_get_stream_with_hosts(
        initial_url,
        ALLOWED_HOSTS,
        cancel,
        timeout_secs,
        |_, _| {},
        on_chunk,
    )
}

#[cfg(not(windows))]
fn http_get_stream<F>(
    _initial_url: &str,
    _cancel: &AtomicBool,
    _timeout_secs: u64,
    _expected_max: u64,
    _on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    Err("Atualização via WinHTTP disponível apenas no Windows.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert!(is_newer_version("0.1.1", "0.1.0").unwrap());
        assert!(is_newer_version("v0.10.0", "0.9.9").unwrap());
        assert!(is_newer_version("0.1.0.1", "0.1.0").unwrap());
        assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.0.9", "0.1.0").unwrap());
        assert!(parse_version("bad").is_err());
        assert!(parse_version("1").is_err());
    }

    #[test]
    fn url_validation_enforces_https_and_allowlist() {
        assert!(parse_and_validate_url(UPDATE_FEED_URL).is_ok());
        assert!(parse_and_validate_url(
            "https://objects.githubusercontent.com/github-production-release-asset/foo"
        )
        .is_ok());
        assert!(parse_and_validate_url(
            "https://release-assets.githubusercontent.com/bar/GoLiveRustCord.exe"
        )
        .is_ok());
        assert!(parse_and_validate_url("http://github.com/a").is_err());
        assert!(parse_and_validate_url("https://evil.example.com/a.exe").is_err());
        assert!(parse_and_validate_url("https://user:pass@github.com/a").is_err());
        assert!(parse_and_validate_url("https://github.com/a#frag").is_err());
        assert!(parse_and_validate_url("https://github.com:8443/a").is_err());
    }

    #[test]
    fn manifest_validation_rejects_bad_schema_and_hash() {
        let valid = serde_json::json!({
            "schemaVersion": 1,
            "version": "0.1.1",
            "platform": "win-x64",
            "exeUrl": "https://github.com/RicardoMercy/GoLiveRustCord/releases/download/v0.1.1/GoLiveRustCord.exe",
            "sha256": "a".repeat(64),
            "bytes": 2_000_000,
            "publishedAt": "2026-12-27T03:00:00Z",
            "notes": "Test"
        });
        assert!(validate_manifest(valid.to_string().as_bytes()).is_ok());

        let mut bad = valid.clone();
        bad["schemaVersion"] = serde_json::json!(2);
        assert!(validate_manifest(bad.to_string().as_bytes()).is_err());

        let mut bad_hash = valid.clone();
        bad_hash["sha256"] = serde_json::json!("short");
        assert!(validate_manifest(bad_hash.to_string().as_bytes()).is_err());

        let mut bad_host = valid;
        bad_host["exeUrl"] = serde_json::json!("https://evil.test/x.exe");
        assert!(validate_manifest(bad_host.to_string().as_bytes()).is_err());
    }

    #[test]
    fn auto_check_interval_is_12_hours() {
        let now: DateTime<Utc> = "2026-12-27T12:00:00Z".parse().unwrap();
        assert!(auto_check_due(None, now));
        assert!(auto_check_due(Some(""), now));
        assert!(auto_check_due(Some("invalid"), now));
        assert!(!auto_check_due(Some("2026-12-27T06:00:00Z"), now));
        assert!(auto_check_due(Some("2026-12-27T00:00:00Z"), now));
    }

    #[test]
    fn atomic_swap_and_cleanup_work_in_temp_dir() {
        let dir = std::env::temp_dir().join(format!("golive_swap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let current = dir.join("GoLiveRustCord.exe");
        let staged = dir.join(".GoLiveRustCord-update-1.tmp");
        let mut old_bytes = b"MZOLD".to_vec();
        old_bytes.resize(1024, 0x11);
        let mut new_bytes = b"MZNEW".to_vec();
        new_bytes.resize(1024, 0x22);
        fs::write(&current, &old_bytes).unwrap();
        fs::write(&staged, &new_bytes).unwrap();
        let expected_hash = format!("{:x}", Sha256::digest(&new_bytes));

        atomic_swap_exe(&current, &staged, &expected_hash).unwrap();
        assert_eq!(fs::read(&current).unwrap(), new_bytes);
        assert!(!staged.exists());

        cleanup_old_binaries_in(&dir, 3);
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(leftovers, vec!["GoLiveRustCord.exe".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
