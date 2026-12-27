param(
    [string]$Notes = "Versão do GoLive RustCord",
    [string]$IsccPath = ""
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

# Windows PowerShell 5.1 treats native stderr progress lines (e.g. cargo "Compiling ...") as
# terminating errors under 'Stop'; switch to 'Continue' and check $LASTEXITCODE explicitly.
$prevPref = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
# Avoid recording local profile and checkout names in compiled Rust paths.
$priorFlags = $env:CARGO_ENCODED_RUSTFLAGS
$flags = @()
if ($priorFlags) {
    $flags += $priorFlags
} elseif ($env:RUSTFLAGS) {
    $flags += $env:RUSTFLAGS -split ' ' | Where-Object { $_ }
}
if ($env:USERPROFILE) { $flags += "--remap-path-prefix=$env:USERPROFILE=/user" }
if ($env:CARGO_HOME) { $flags += "--remap-path-prefix=$env:CARGO_HOME=/cargo" }
$flags += "--remap-path-prefix=$root=/src"
try {
    $env:CARGO_ENCODED_RUSTFLAGS = $flags -join [char]31
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "Tests failed" }

    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "Release build failed" }
    $ErrorActionPreference = $prevPref
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $priorFlags
}

$cargoToml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
$version = [regex]::Match($cargoToml, '(?m)^version\s*=\s*"([^"]+)"').Groups[1].Value
if (-not $version) { throw "Could not read version from Cargo.toml" }

if (-not $IsccPath) {
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) {
        $IsccPath = $cmd.Source
    } else {
        $candidates = @(
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
            "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
        )
        $IsccPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    }
}

$exe = Get-Item (Join-Path $root 'target\release\GoLiveRustCord.exe')
$updateBin = Join-Path $root 'target\release\goliverustcord-update.bin'
Copy-Item -LiteralPath $exe.FullName -Destination $updateBin -Force
$hash = (Get-FileHash -LiteralPath $updateBin -Algorithm SHA256).Hash.ToLowerInvariant()

$setupLine = ""
$setupUrl = ""
$setupHash = ""
$setupBytes = 0
if ($IsccPath -and (Test-Path -LiteralPath $IsccPath)) {
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $IsccPath "/DAppVersion=$version" (Join-Path $root 'installer\GoLiveRustCord.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }
    $ErrorActionPreference = $prevPref
    $setup = Get-Item (Join-Path $root 'target\release\GoLiveRustCord-Setup.exe')
    $setupHash = (Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $setupBytes = $setup.Length
    $setupUrl = "https://github.com/RicardoMercy/GoLiveRustCord/releases/download/v$version/GoLiveRustCord-Setup.exe"
    $setupLine = "target\release\GoLiveRustCord-Setup.exe "
}

$manifest = [ordered]@{
    schemaVersion = 1
    version       = $version
    platform      = 'win-x64'
    exeUrl        = "https://github.com/RicardoMercy/GoLiveRustCord/releases/download/v$version/goliverustcord-update.bin"
    sha256        = $hash
    bytes         = $exe.Length
    setupUrl      = $setupUrl
    setupSha256   = $setupHash
    setupBytes    = $setupBytes
    publishedAt   = [DateTimeOffset]::UtcNow.ToString('o')
    notes         = $Notes
}

$json = $manifest | ConvertTo-Json -Depth 4
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $root 'update.json'), $json, $utf8NoBom)

Write-Output "Built v$version ($($exe.Length) bytes, sha256=$hash)"
Write-Output "Publish with: gh release create v$version ${setupLine}target\release\goliverustcord-update.bin update.json --title `"GoLive RustCord v$version`" --notes `"$Notes`""
