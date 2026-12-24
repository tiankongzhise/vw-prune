#Requires -Version 5.1
<#
.SYNOPSIS
    构建 vw-prune 静默 WebUI 版本并在桌面生成快捷方式。
.DESCRIPTION
    1. 使用 -H windowsgui 编译 dist\vw-prune.exe（无控制台窗口，后台静默运行）。
    2. 在桌面创建快捷方式，双击即自动在默认浏览器打开带会话令牌的 WebUI。
    3. 关闭方式：在 WebUI 页面右上角点击「关闭服务」按钮，后台进程自动退出并清理内存。

    运行方式：
      - 双击同目录下的 Create-DesktopShortcut.cmd（推荐，自动绕过执行策略限制）；
      - 或右键本脚本 ->「使用 PowerShell 运行」。
#>
[CmdletBinding()]
param(
    # 跳过重新编译，直接使用已有的 dist\vw-prune.exe
    [switch]$NoBuild,
    # 创建完成后立即通过快捷方式启动一次 WebUI
    [switch]$Launch
)

$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = (Get-Location).Path
}

$DistDir  = Join-Path $ProjectRoot 'dist'
$ExePath  = Join-Path $DistDir 'vw-prune.exe'
$IconPath = Join-Path $ProjectRoot 'assets\vw-prune.ico'

if (-not (Test-Path -LiteralPath $IconPath)) {
    throw "找不到图标文件：$IconPath"
}

if (-not $NoBuild) {
    $goCmd = Get-Command go -ErrorAction SilentlyContinue
    if (-not $goCmd) {
        throw '未在 PATH 中找到 Go 编译器（go.exe）。请安装 Go 1.22+ 并加入 PATH，或加 -NoBuild 参数复用已构建的 dist\vw-prune.exe。'
    }
    Write-Host '正在构建无窗口后台版本 dist\vw-prune.exe ...' -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $DistDir -Force | Out-Null
    Push-Location $ProjectRoot
    try {
        & go build -trimpath -ldflags='-s -w -H windowsgui' -o $ExePath .
        if ($LASTEXITCODE -ne 0) {
            throw "go build 失败（退出码 $LASTEXITCODE）"
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "找不到可执行文件：$ExePath"
}

# GetFolderPath('Desktop') 会自动适配被 OneDrive 重定向的桌面目录
$DesktopDir = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($DesktopDir)) {
    $DesktopDir = [Environment]::GetFolderPath('DesktopDirectory')
}
if ([string]::IsNullOrWhiteSpace($DesktopDir)) {
    throw '无法确定系统桌面目录。'
}

$ShortcutPath = Join-Path $DesktopDir 'vw-prune WebUI.lnk'
$wsh = New-Object -ComObject WScript.Shell
try {
    $shortcut = $wsh.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath       = $ExePath
    $shortcut.Arguments        = '--web --open-browser'
    $shortcut.WorkingDirectory = $ProjectRoot
    $shortcut.IconLocation     = "$IconPath,0"
    $shortcut.WindowStyle      = 1
    $shortcut.Description      = '启动 vw-prune 本地 WebUI（后台静默运行，网页右上角可关闭服务）'
    $shortcut.Save()
} finally {
    [Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) | Out-Null
}

Write-Host ''
Write-Host '桌面快捷方式已创建成功！' -ForegroundColor Green
Write-Host "  快捷方式位置: $ShortcutPath"
Write-Host "  程序路径:     $ExePath"
Write-Host '使用方法：双击桌面快捷方式 -> 后台静默启动服务并自动在默认浏览器打开页面。'
Write-Host '关闭方法：在网页右上角点击「关闭服务」按钮即可停止后台进程并清理内存。'

if ($Launch) {
    Write-Host '正在通过桌面快捷方式启动 WebUI...' -ForegroundColor Cyan
    Start-Process -FilePath $ShortcutPath
}
