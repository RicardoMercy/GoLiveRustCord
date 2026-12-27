use chrono::Local;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAX_LOG_LINES: usize = 1000;
const MAX_FILE_BYTES: u64 = 2_000_000;

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: &'static str,
    pub component: &'static str,
    pub message: String,
}

impl LogEntry {
    pub fn format_line(&self) -> String {
        format!(
            "[{}] [{}][{}] {}",
            self.timestamp, self.level, self.component, self.message
        )
    }

    pub fn format_compact(&self) -> String {
        // Show HH:MM:SS.mmm inside the compact UI log drawer
        let ts = if self.timestamp.len() >= 23 {
            &self.timestamp[11..]
        } else {
            &self.timestamp
        };
        format!("[{ts}] [{}][{}] {}", self.level, self.component, self.message)
    }
}

#[derive(Clone)]
pub struct AppLogger {
    inner: Arc<Mutex<LoggerInner>>,
}

struct LoggerInner {
    entries: VecDeque<LogEntry>,
    log_path: Option<PathBuf>,
    file: Option<fs::File>,
    written_bytes: u64,
    revision: u64,
}

impl AppLogger {
    pub fn new(data_dir: &Path) -> Self {
        let log_dir = data_dir.join("logs");
        let _ = fs::create_dir_all(&log_dir);
        let log_path = log_dir.join("golive-rustcord.log");
        let written_bytes = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        let file = OpenOptions::new().create(true).append(true).open(&log_path).ok();
        Self {
            inner: Arc::new(Mutex::new(LoggerInner {
                entries: VecDeque::with_capacity(256),
                log_path: Some(log_path),
                file,
                written_bytes,
                revision: 0,
            })),
        }
    }

    pub fn revision(&self) -> u64 {
        self.inner.lock().map(|g| g.revision).unwrap_or(0)
    }

    pub fn info(&self, component: &'static str, message: impl Into<String>) {
        self.push("info", component, message.into());
    }

    pub fn warn(&self, component: &'static str, message: impl Into<String>) {
        self.push("warn", component, message.into());
    }

    pub fn error(&self, component: &'static str, message: impl Into<String>) {
        self.push("error", component, message.into());
    }

    fn push(&self, level: &'static str, component: &'static str, raw_message: String) {
        let message = redact_secrets(&raw_message);
        let entry = LogEntry {
            timestamp: Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string(),
            level,
            component,
            message,
        };
        let line = entry.format_line();
        if let Ok(mut guard) = self.inner.lock() {
            if guard.entries.len() >= MAX_LOG_LINES {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry);
            guard.revision = guard.revision.wrapping_add(1);
            let path_opt = guard.log_path.clone();
            if let Some(ref path) = path_opt {
                if guard.written_bytes > MAX_FILE_BYTES {
                    guard.file = None;
                    let old = path.with_extension("log.old");
                    let _ = fs::remove_file(&old);
                    let _ = fs::rename(path, &old);
                    guard.file = OpenOptions::new().create(true).append(true).open(path).ok();
                    guard.written_bytes = 0;
                } else if guard.file.is_none() {
                    guard.file = OpenOptions::new().create(true).append(true).open(path).ok();
                }
                if let Some(ref mut file) = guard.file
                    && writeln!(file, "{line}").is_ok()
                {
                    guard.written_bytes = guard.written_bytes.saturating_add(line.len() as u64 + 1);
                }
            }
        }
    }

    pub fn recent(&self) -> Vec<LogEntry> {
        self.inner
            .lock()
            .map(|g| g.entries.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Loads up to `max_lines` recent log lines from `logs/golive-rustcord.log` for CLI `--diagnose`.
pub fn read_recent_entries_from_disk(data_dir: &Path, max_lines: usize) -> Vec<LogEntry> {
    let path = data_dir.join("logs").join("golive-rustcord.log");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..]
        .iter()
        .map(|line| {
            // Expected format: [YYYY-MM-DD HH:MM:SS.mmm] [level][component] message
            let red = redact_secrets(line);
            if let Some(rest) = red.strip_prefix('[')
                && let Some((ts, after_ts)) = rest.split_once("] [")
                && let Some((lvl, after_lvl)) = after_ts.split_once("][")
                && let Some((comp, msg)) = after_lvl.split_once("] ")
            {
                let level_static = match lvl.to_ascii_lowercase().as_str() {
                    "warn" => "warn",
                    "error" => "error",
                    _ => "info",
                };
                return LogEntry {
                    timestamp: ts.to_string(),
                    level: level_static,
                    component: Box::leak(comp.to_string().into_boxed_str()),
                    message: msg.to_string(),
                };
            }
            LogEntry {
                timestamp: String::new(),
                level: "info",
                component: "log",
                message: red,
            }
        })
        .collect()
}

/// Installs a panic hook that appends crash payload + file:line to golive-rustcord.log.
pub fn install_panic_hook(logger: AppLogger) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".into());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic".into()
        };
        logger.error("panic", format!("PANIC at {loc}: {payload}"));
        prev(info);
    }));
}

/// Removes WireGuard keys and Discord-like auth tokens before storing or copying any text.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        let trimmed = lower.trim_start();
        if (trimmed.starts_with("privatekey")
            || trimmed.starts_with("presharedkey")
            || trimmed.starts_with("publickey"))
            && let Some(eq) = line.find('=')
        {
            out.push_str(&line[..=eq]);
            out.push_str(" [REDACTED]");
            continue;
        }
        out.push_str(&redact_tokens_in_line(line));
    }
    out
}

fn redact_tokens_in_line(line: &str) -> String {
    let mut modified = false;
    let mut parts = Vec::new();
    for seg in line.split_inclusive(' ') {
        let (tok, trail) = match seg.strip_suffix(' ') {
            Some(t) => (t, " "),
            None => (seg, ""),
        };
        let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        if looks_like_discord_token(clean) {
            modified = true;
            parts.push(format!("[TOKEN_REDACTED]{trail}"));
        } else {
            parts.push(seg.to_string());
        }
    }
    if modified {
        parts.concat()
    } else {
        line.to_string()
    }
}

fn looks_like_discord_token(s: &str) -> bool {
    if s.starts_with("mfa.") && s.len() >= 40 {
        return true;
    }
    let mut iter = s.split('.');
    let (Some(a), Some(b), Some(c), None) = (iter.next(), iter.next(), iter.next(), iter.next())
    else {
        return false;
    };
    let is_tok_char = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';
    a.len() >= 18
        && b.len() >= 5
        && c.len() >= 24
        && a.chars().all(is_tok_char)
        && b.chars().all(is_tok_char)
        && c.chars().all(is_tok_char)
}

/// Sanitizes user file paths while preserving recognizable filenames.
pub fn sanitize_path(value: &str) -> String {
    let raw = value.trim();
    if raw.is_empty() {
        return "ausente".to_string();
    }
    if !raw.contains('\\') && !raw.contains('/') && is_known_segment(raw) {
        return raw.to_string();
    }
    let vars: &[(&str, &str)] = &[
        ("LOCALAPPDATA", "%LOCALAPPDATA%"),
        ("APPDATA", "%APPDATA%"),
        ("ProgramData", "%PROGRAMDATA%"),
        ("ProgramFiles", "%PROGRAMFILES%"),
        ("ProgramFiles(x86)", "%PROGRAMFILES(X86)%"),
        ("ProgramW6432", "%PROGRAMW6432%"),
        ("PUBLIC", "%PUBLIC%"),
        ("TEMP", "%TEMP%"),
        ("USERPROFILE", "<usuario>"),
    ];
    let candidate_lower = raw.to_ascii_lowercase();
    for (var, placeholder) in vars {
        if let Ok(base) = std::env::var(var) {
            let trimmed_base = base.trim_end_matches(['\\', '/']);
            if trimmed_base.is_empty() {
                continue;
            }
            let base_lower = trimmed_base.to_ascii_lowercase();
            if candidate_lower == base_lower
                || candidate_lower.starts_with(&format!("{base_lower}\\"))
                || candidate_lower.starts_with(&format!("{base_lower}/"))
            {
                let tail = &raw[trimmed_base.len()..];
                let all_known = tail
                    .split(['\\', '/'])
                    .filter(|s| !s.is_empty())
                    .all(is_known_segment);
                if all_known {
                    return format!("{placeholder}{tail}");
                }
                return format!("{placeholder}\\<hash:{}>", short_hash(tail));
            }
        }
    }
    format!("<path:{}>", short_hash(raw))
}

fn is_known_segment(seg: &str) -> bool {
    let s = seg.to_ascii_lowercase();
    matches!(
        s.as_str(),
        "programs"
            | "resources"
            | "rustcord"
            | "rustcord.exe"
            | "rustcord.exe.webview2"
            | "config"
            | "rustcord.log"
            | "rustcord-2.log"
            | "rustcord-previous.log"
            | "wiresock secure connect"
            | "sdk"
            | "wiresock-client.exe"
            | "wgbooster.dll"
            | "golivebypass"
            | "golivebypass-rustcord"
            | "wireguard.conf"
            | "wiresock-rustcord.conf"
            | "wiresock-discord.conf"
            | "wiresock-runtime.log"
            | "golive-rustcord.log"
            | "plugin-vpn"
            | "rotas"
            | "logs"
    ) || s.starts_with("app-")
}

pub fn short_hash(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    let digest = hasher.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", digest[0], digest[1], digest[2], digest[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_wireguard_keys_and_tokens() {
        let sample = "[Interface]\nPrivateKey = ABC123=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = XYZ999=\nPresharedKey = KKK=\nEndpoint = 1.2.3.4:51820";
        let out = redact_secrets(sample);
        assert!(!out.contains("ABC123="));
        assert!(!out.contains("XYZ999="));
        assert!(!out.contains("KKK="));
        assert!(out.contains("PrivateKey = [REDACTED]"));
        assert!(out.contains("PublicKey = [REDACTED]"));
        assert!(out.contains("PresharedKey = [REDACTED]"));
        assert!(out.contains("Endpoint = 1.2.3.4:51820"));

        let with_mfa = "auth header mfa.abcdefghijklmnopqrstuvwxyz0123456789ABCDEF failed";
        assert!(!redact_secrets(with_mfa).contains("mfa.abc"));
        assert!(redact_secrets(with_mfa).contains("[TOKEN_REDACTED]"));

        // Construct synthetic token-like string at runtime so static secret scanners do not false-positive.
        let fake_p1 = ["MTEyMjMzNDQ1", "NTY2Nzc4ODk5"].concat();
        let fake_p2 = "GabcDE";
        let fake_p3 = "abcdefghijklmnopqrstuvwxyz012345";
        let with_jwt_sp = format!("tok {fake_p1}.{fake_p2}.{fake_p3} end");
        assert!(redact_secrets(&with_jwt_sp).contains("[TOKEN_REDACTED]"));
        assert_eq!(sanitize_path("rustcord.exe"), "rustcord.exe");
    }
}
