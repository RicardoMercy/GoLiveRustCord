# GoLive RustCord

GoLive bypass for RustCord on Windows, powered by WireSock.

## Download

- **Installer (recommended):** [GoLiveRustCord-Setup.exe](https://github.com/RicardoMercy/GoLiveRustCord/releases/latest/download/GoLiveRustCord-Setup.exe) — installs per-user into `%LOCALAPPDATA%\Programs\GoLiveRustCord\` with no admin prompt, adds Start Menu entry, and uninstalls cleanly from Windows Settings.
- **Portable:** [GoLiveRustCord.exe](https://github.com/RicardoMercy/GoLiveRustCord/releases/latest/download/GoLiveRustCord.exe)
- **Website:** [ricardomercy.github.io/GoLiveRustCord](https://ricardomercy.github.io/GoLiveRustCord/)

## What it does

- Routes only `rustcord.exe` through WireSock so the rest of your PC stays direct.
- Automatically switches route without extra UAC prompts on high voice ping, disconnect loops, handshake failures, or stalled streams.
- Auto-activates when a Go Live stream stalls at 0 kbps (if WireSock is installed) and drops back to direct connection once video flows (**Modo Economia**).
- Updates in place from **Configurações → Atualizações** with SHA-256 verification.
- Copies redacted diagnostic logs in one click (**Copiar log de diagnóstico…** or tray menu).

## Build from source

Requires Windows, Rust (MSVC), and the Windows 10/11 SDK (`rc.exe` is detected automatically). Inno Setup 6.6+ is optional for compiling `installer/GoLiveRustCord.iss`.

To build both binaries and generate `update.json`:

```powershell
.\scripts\release.ps1 -Notes "Release notes"
```

## CLI flags

- `--status` — print detected RustCord, WireSock SDK, routes, and telemetry
- `--diagnose` — print the redacted diagnostic report
- `--preview-config` — print the generated `wiresock-rustcord.conf` (secrets redacted)
- `--probe-routes` — run ICMP and WireGuard handshake probes on all routes
- `--check-update` — check GitHub Releases `update.json`
- `--start-minimized` — start in the system tray

## Uninstall

Remove **GoLive RustCord** from **Settings → Installed Apps**. For the portable `.exe`, delete the file and `%LOCALAPPDATA%\GoLiveBypass-RustCord\`.

## License

GPL-3.0-or-later — see [LICENSE](LICENSE).
