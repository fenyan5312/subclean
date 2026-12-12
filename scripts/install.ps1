# Xiao9clean 本地一键安装（Windows / PowerShell 5.1+）
#
# 用法（普通用户权限即可，不需要管理员）：
#   powershell -ExecutionPolicy Bypass -File install.ps1
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Port 8080 -Dir "$env:LOCALAPPDATA\Xiao9clean"
#   powershell -ExecutionPolicy Bypass -File install.ps1 -FromSource -Repo "D:\desktop\项目\订阅清洗定制"
#
# 做四件事：拿到二进制 → 建数据目录 → 注册开机自启 → 启动并验证 /api/health。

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
$AppName = "Xiao9clean"
$Owner = "fenyan5312"
$RepoName = "subclean"

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg) { Write-Host "  OK  $msg" -ForegroundColor Green }
function Write-Warn2($msg) { Write-Host "  !!  $msg" -ForegroundColor Yellow }

# ---------- 1. 目录 ----------
if (-not $Dir) { $Dir = Join-Path $env:LOCALAPPDATA "Xiao9clean" }
$BinDir = Join-Path $Dir "bin"
$DataDir = Join-Path $Dir "data"
New-Item -ItemType Directory -Force -Path $BinDir, $DataDir | Out-Null
$Exe = Join-Path $BinDir "subclean.exe"
Write-Step "安装目录：$Dir"

# ---------- 2. 拿二进制 ----------
function Get-Arch {
    switch ($env:PROCESSOR_ARCHITECTURE) {
        "ARM64" { return "arm64" }
        default { return "amd64" }
    }
}

function Build-FromSource($src) {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        throw "没找到 go，无法从源码构建。请先安装 Go 1.22+，或不加 -FromSource 用发布包。"
    }
    if (-not $src) { throw "-FromSource 需要同时给 -Repo <项目路径>。" }
    Write-Step "从源码构建：$src"
    Push-Location $src
    try {
        & go build -o $Exe ./cmd/subclean
        if ($LASTEXITCODE -ne 0) { throw "go build 失败（exit $LASTEXITCODE）" }
    } finally { Pop-Location }
    Write-Ok "已构建 $Exe"
}

if ($FromSource) {
    Build-FromSource $Repo
} elseif (Test-Path $Exe) {
    Write-Ok "已有二进制，跳过下载：$Exe"
} else {
    $arch = Get-Arch
    $asset = "subclean-windows-$arch.exe"
    $url = "https://github.com/$Owner/$RepoName/releases/$Tag/download/$asset"
    if ($Tag -eq "latest") {
        $url = "https://github.com/$Owner/$RepoName/releases/latest/download/$asset"
    }
    if ($Mirror) { $url = $Mirror.TrimEnd("/") + "/" + $url }
    Write-Step "下载 $asset"
    try {
        Invoke-WebRequest -Uri $url -OutFile $Exe -UseBasicParsing -TimeoutSec 120
        Write-Ok "已下载 $Exe"
    } catch {
        Write-Warn2 "下载失败：$($_.Exception.Message)"
        Write-Warn2 "可改用源码安装：install.ps1 -FromSource -Repo <项目路径>"
        throw
    }
}

# ---------- 3. 启动 ----------
function Test-Health {
    param([int]$p)
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$p/api/health" -UseBasicParsing -TimeoutSec 5
        if ($r.StatusCode -eq 200) { return $r.Content }
    } catch { }
    return $null
}

$args = "-addr ${Bind}:${Port} -data `"$DataDir`""
$running = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
if ($running) {
    Write-Warn2 "端口 $Port 已被占用（PID $($running.OwningProcess)），先复用现有实例验证。"
} else {
    Write-Step "启动服务 $Bind`:$Port"
    $log = Join-Path $Dir "web.log"
    $cmd = "`"$Exe`" $args > `"$log`" 2>&1"
    Start-Process -FilePath $env:ComSpec -ArgumentList "/c", $cmd -WorkingDirectory $Dir -WindowStyle Hidden | Out-Null
    Start-Sleep -Seconds 2
}

$health = $null
for ($i = 0; $i -lt 15; $i++) {
    $health = Test-Health $Port
    if ($health) { break }
    Start-Sleep -Milliseconds 700
}
if (-not $health) { throw "服务没有起来，看日志：$(Join-Path $Dir 'web.log')" }
Write-Ok "健康检查通过：$health"

# ---------- 4. 开机自启 ----------
$taskName = "Xiao9clean"
try {
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }
    $action = New-ScheduledTaskAction -Execute $Exe -Argument $args -WorkingDirectory $Dir
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Description "Xiao9clean 订阅清洗台（本地）" | Out-Null
    Write-Ok "已注册计划任务：$taskName（登录时自启）"
} catch {
    Write-Warn2 "计划任务注册失败（$($_.Exception.Message)），改用启动文件夹快捷方式。"
    try {
        $startup = [Environment]::GetFolderPath("Startup")
        $ws = New-Object -ComObject WScript.Shell
        $lnk = $ws.CreateShortcut((Join-Path $startup "Xiao9clean.lnk"))
        $lnk.TargetPath = $Exe
        $lnk.Arguments = $args
        $lnk.WorkingDirectory = $Dir
        $lnk.Save()
        Write-Ok "已写入启动文件夹：$(Join-Path $startup 'Xiao9clean.lnk')"
    } catch {
        Write-Warn2 "自启也没配上，需要时手动运行：$Exe $args"
    }
}

Write-Host ""
Write-Host "安装完成" -ForegroundColor Green
Write-Host "  访问地址 : http://${Bind}:${Port}"
Write-Host "  程序     : $Exe"
Write-Host "  数据目录 : $DataDir"
Write-Host "  日志     : $(Join-Path $Dir 'web.log')"
