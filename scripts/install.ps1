# Xiao9clean one-shot installer (Windows / PowerShell 5.1+)
#
# Usage (normal user, no admin required):
#   powershell -ExecutionPolicy Bypass -File install.ps1
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Port 8080 -Dir "$env:LOCALAPPDATA\Xiao9clean"
#   powershell -ExecutionPolicy Bypass -File install.ps1 -FromSource -Repo "D:\path\to\subclean"
#
# Steps: get binary -> create data dir -> register autostart -> start -> verify /api/health.

param(
    [int]$Port = 8080,
    [string]$Bind = "127.0.0.1",
    [string]$Dir = "",
    [string]$Repo = "",
    [string]$Tag = "latest",
    [switch]$FromSource,
    [string]$Mirror = ""
)

$ErrorActionPreference = "Stop"
$Owner = "fenyan5312"
$RepoName = "subclean"

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg) { Write-Host "  OK  $msg" -ForegroundColor Green }
function Write-Warn2($msg) { Write-Host "  !!  $msg" -ForegroundColor Yellow }

# ---------- 1. directories ----------
if (-not $Dir) { $Dir = Join-Path $env:LOCALAPPDATA "Xiao9clean" }
$BinDir = Join-Path $Dir "bin"
$DataDir = Join-Path $Dir "data"
New-Item -ItemType Directory -Force -Path $BinDir, $DataDir | Out-Null
$Exe = Join-Path $BinDir "subclean.exe"
Write-Step "Install dir: $Dir"

# ---------- 2. get binary ----------
function Get-Arch {
    switch ($env:PROCESSOR_ARCHITECTURE) {
        "ARM64" { return "arm64" }
        default { return "amd64" }
    }
}

function Build-FromSource($src) {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        throw "Go not found. Install Go 1.22+ first, or drop -FromSource to use the release binary."
    }
    if (-not $src) { throw "-FromSource requires -Repo <project path>." }
    Write-Step "Build from source: $src"
    Push-Location $src
    try {
        & go build -o $Exe ./cmd/subclean
        if ($LASTEXITCODE -ne 0) { throw "go build failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }
    Write-Ok "Built $Exe"
}

if ($FromSource) {
    Build-FromSource $Repo
} elseif (Test-Path $Exe) {
    Write-Ok "Binary already present, skip download: $Exe"
} else {
    $arch = Get-Arch
    $asset = "subclean-windows-$arch.exe"
    $url = "https://github.com/$Owner/$RepoName/releases/$Tag/download/$asset"
    if ($Tag -eq "latest") {
        $url = "https://github.com/$Owner/$RepoName/releases/latest/download/$asset"
    }
    if ($Mirror) { $url = $Mirror.TrimEnd("/") + "/" + $url }
    Write-Step "Download $asset"
    try {
        Invoke-WebRequest -Uri $url -OutFile $Exe -UseBasicParsing -TimeoutSec 120
        Write-Ok "Downloaded $Exe"
    } catch {
        Write-Warn2 "Download failed: $($_.Exception.Message)"
        Write-Warn2 "Try source install: install.ps1 -FromSource -Repo <project path>"
        throw
    }
}

# ---------- 3. start ----------
function Test-Health {
    param([int]$p)
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$p/api/health" -UseBasicParsing -TimeoutSec 5
        if ($r.StatusCode -eq 200) { return $r.Content }
    } catch { }
    return $null
}

$svcArgs = "-addr " + $Bind + ":" + $Port + " -data `"" + $DataDir + "`""
$running = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($running) {
    Write-Warn2 "Port $Port already in use (PID $($running.OwningProcess)), reusing it."
} else {
    Write-Step "Start service on ${Bind}:${Port}"
    $log = Join-Path $Dir "web.log"
    # Use a small launcher so quoting and log redirection behave the same everywhere.
    $launcher = Join-Path $Dir "start.cmd"
    $lines = @(
        '@echo off',
        ('"' + $Exe + '" ' + $svcArgs + ' >> "' + $log + '" 2>&1')
    )
    Set-Content -Path $launcher -Value $lines -Encoding ASCII
    Start-Process -FilePath $launcher -WorkingDirectory $Dir -WindowStyle Hidden | Out-Null
    Start-Sleep -Seconds 2
}

$health = $null
for ($i = 0; $i -lt 15; $i++) {
    $health = Test-Health $Port
    if ($health) { break }
    Start-Sleep -Milliseconds 700
}
if (-not $health) { throw "Service did not start. Check log: $(Join-Path $Dir 'web.log')" }
Write-Ok "Health check passed: $health"

# ---------- 4. autostart ----------
$taskName = "Xiao9clean"
try {
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    $action = New-ScheduledTaskAction -Execute (Join-Path $Dir 'start.cmd') -WorkingDirectory $Dir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description "Xiao9clean local subscription cleaner" | Out-Null
    Write-Ok "Scheduled task registered: $taskName (start at logon)"
} catch {
    Write-Warn2 "Scheduled task failed ($($_.Exception.Message)), falling back to Startup shortcut."
    try {
        $startup = [Environment]::GetFolderPath("Startup")
        $ws = New-Object -ComObject WScript.Shell
        $lnk = $ws.CreateShortcut((Join-Path $startup "Xiao9clean.lnk"))
        $lnk.TargetPath = $Exe
        $lnk.Arguments = $svcArgs
        $lnk.WorkingDirectory = $Dir
        $lnk.Save()
        Write-Ok "Startup shortcut written: $(Join-Path $startup 'Xiao9clean.lnk')"
    } catch {
        Write-Warn2 "Autostart not configured. Run manually: $Exe $svcArgs"
    }
}

Write-Host ""
Write-Host "Install complete" -ForegroundColor Green
Write-Host "  URL     : http://${Bind}:${Port}"
Write-Host "  Binary  : $Exe"
Write-Host "  Data    : $DataDir"
Write-Host "  Log     : $(Join-Path $Dir 'web.log')"
