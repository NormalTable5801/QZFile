# 清理测试残骸（QZFile 的 Windows 磁盘占用问题，见 docs/DISK-USAGE.md）
#
# 只动 target\scratch 里 qzsfs-test-* 这一种目录，别的什么都不碰。
#
# 用法：
#   pwsh scripts/clean-scratch.ps1                  # 清 6 小时前的
#   pwsh scripts/clean-scratch.ps1 -OlderThanHours 1
#   pwsh scripts/clean-scratch.ps1 -All             # 全清（确认没有别的测试在跑）
#   pwsh scripts/clean-scratch.ps1 -Root D:\src\QZFile
#   pwsh scripts/clean-scratch.ps1 -ScratchDir D:\scratch -All   # 清别处的 scratch
#
# 退出码：0 正常（哪怕没东西可清）；2 参数错误。
#
# 为什么不删整个 target\scratch：可能还有并发跑的测试在用里面的目录。
# 按"最后写入时间"过滤，是目前唯一不需要锁也能安全并发的判据。

[CmdletBinding()]
param(
    [string]$Root = "",
    [int]$OlderThanHours = 6,
    [switch]$All,
    [string]$ScratchDir = ""
)

$ErrorActionPreference = 'Stop'

if ($OlderThanHours -lt 0) {
    Write-Host "-OlderThanHours 不能是负数" -ForegroundColor Red
    exit 2
}

if ($ScratchDir) {
    $scratch = $ScratchDir
}
else {
    if (-not $Root) { $Root = Join-Path $PSScriptRoot '..' }
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'Cargo.toml'))) {
        Write-Host "不是 QZFile 仓库：$Root（要清别处的目录请用 -ScratchDir）" -ForegroundColor Red
        exit 2
    }
    $scratch = Join-Path (Resolve-Path -LiteralPath $Root).Path 'target\scratch'
}
if (-not (Test-Path -LiteralPath $scratch)) {
    Write-Host "没有 $scratch，不用清" -ForegroundColor Green
    exit 0
}

function Get-TreeBytes([string]$Path) {
    $sum = 0L
    Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue |
        ForEach-Object { $sum += $_.Length }
    return $sum
}

function Format-MiB([long]$Bytes) { '{0:N1} MiB' -f ($Bytes / 1MB) }

$targets = Get-ChildItem -LiteralPath $scratch -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'qzsfs-test-*' }

if (-not $All) {
    $cutoff = (Get-Date).AddHours(-$OlderThanHours)
    $targets = $targets | Where-Object { $_.LastWriteTime -lt $cutoff }
}

if (-not $targets) {
    $left = Get-TreeBytes $scratch
    Write-Host "没有需要清理的目录（target\scratch 现有 $(Format-MiB $left)）" -ForegroundColor Green
    exit 0
}

$before = Get-TreeBytes $scratch
$freed = 0L
$removed = 0
$failed = @()

foreach ($dir in $targets) {
    $size = Get-TreeBytes $dir.FullName
    try {
        # 目录里可能还有被进程占着的镜像。删不掉就跳过，不报错——
        # 清理脚本失败不该让门禁变红，下一轮再删。
        Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction Stop
        $freed += $size
        $removed++
    }
    catch {
        $failed += $dir.Name
    }
}

$after = Get-TreeBytes $scratch
Write-Host ("清理 {0} 个目录，回收 {1}；target\scratch 从 {2} 降到 {3}" -f `
        $removed, (Format-MiB $freed), (Format-MiB $before), (Format-MiB $after)) -ForegroundColor Green

if ($failed.Count -gt 0) {
    Write-Host ("{0} 个目录删不掉（多半还有进程占着镜像），下一轮再清：" -f $failed.Count) -ForegroundColor DarkYellow
    $failed | Select-Object -First 10 | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkYellow }
}

exit 0
