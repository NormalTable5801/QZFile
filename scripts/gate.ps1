# QZFile Windows 侧全量门禁（F13）
#
# 与 scripts/gate.sh 一一对应：同样的六道 cargo 门禁（含 GUI feature 两条）、同样的两个可选开关、
# 同样"先跑便宜的"（外加同一条索引执行位检查）。CI 的 windows-2022 job 调本脚本，
# 开发者在本地也调它——两边跑的不是同一条命令，迟早会漂移。
#
# 用法：
#   pwsh scripts/gate.ps1
#   pwsh scripts/gate.ps1 -WithGolden    # 再加 8 GiB 整镜像 golden（要 ≥ 12 GiB 空闲）
#   pwsh scripts/gate.ps1 -WithScale     # 再加 10 万文件规模用例
#   pwsh scripts/gate.ps1 -Root C:\src\QZFile
#   pwsh scripts/gate.ps1 -KeepScratch   # 保留测试残骸现场（默认跑完就清）
#
# 退出码：0 全过；1 有一道红；2 参数错误（含磁盘不够）。
#
# 本脚本会临时把 TMP / TEMP / QZ_SCRATCH_DIR 指到 <仓库>\target\scratch，
# 跑完恢复原值并清掉 6 小时前的残骸（-KeepScratch 可跳过清理）。

[CmdletBinding()]
param(
    [switch]$WithGolden,
    [switch]$WithScale,
    [switch]$KeepScratch,
    [string]$Root = ""
)

$ErrorActionPreference = 'Stop'

if (-not $Root) { $Root = Join-Path $PSScriptRoot '..' }
if (-not (Test-Path -LiteralPath (Join-Path $Root 'Cargo.toml'))) {
    Write-Host "不是 QZFile 仓库：$Root" -ForegroundColor Red
    exit 2
}
Set-Location (Resolve-Path -LiteralPath $Root).Path

# ---------------------------------------------------------------------------
# 测试残骸的落脚点
#
# 全量门禁的测试镜像有几十 GB，落在 %TEMP% 会堆在系统盘上。
# 这里做三件事：
#   1. 把 QZ_SCRATCH_DIR 指到仓库内的 target\scratch —— 跟着 cargo clean 一起消失；
#   2. 把 TMP / TEMP 也指过去 —— 兜住不归本仓库管的第三方 crate（tempfile 之类），
#      它们不会读 QZ_SCRATCH_DIR，只会读 TMP；
#   3. 跑完恢复原值并清掉旧残骸，除非 -KeepScratch。
# ---------------------------------------------------------------------------
$scratchRoot = Join-Path (Get-Location).Path 'target\scratch'
# `New-Item` 没有 `-LiteralPath`（只有 `-Path`），写成 -LiteralPath 会直接
# "A parameter cannot be found that matches parameter name 'LiteralPath'"（exit 1）。
New-Item -ItemType Directory -Force -Path $scratchRoot | Out-Null

$origTmp = $env:TMP
$origTemp = $env:TEMP
$origScratch = $env:QZ_SCRATCH_DIR

$env:QZ_SCRATCH_DIR = $scratchRoot
$env:TMP = $scratchRoot
$env:TEMP = $scratchRoot

# 磁盘守卫：门禁最费盘的是 8 GiB golden 卷 —— 它本身是稀疏的（实占约 137 MiB），
# 但写满 10 万文件那个规模用例会真占 GiB 级。空间不够就直接说清楚，
# 不要让它在跑到一半时以 "No space left on device" 的形式出现。
function Assert-DiskRoom([int]$NeedGiB, [string]$Why) {
    $drive = (Get-Item -LiteralPath $scratchRoot).PSDrive
    if (-not $drive) { return }
    $freeGiB = [math]::Round($drive.Free / 1GB, 1)
    Write-Host "== 磁盘：$($drive.Name) 盘空闲 $freeGiB GiB（scratch = $scratchRoot）"
    if ($freeGiB -lt $NeedGiB) {
        Write-Host "磁盘不够：$Why 需要至少 $NeedGiB GiB，现在只有 $freeGiB GiB" -ForegroundColor Red
        Write-Host "  先清残骸：pwsh scripts/clean-scratch.ps1 -All" -ForegroundColor Red
        exit 2
    }
}

if ($WithScale) {
    Assert-DiskRoom 12 '10 万文件规模用例'
}
if ($WithGolden) {
    # 8 GiB 卷只有 8 个块是实写的，占盘约 137 MiB；要的是给全量哈希留出余量，
    # 不是给 8 GiB 数据。用 -WithScale 那个阈值会把它挡在门外。
    Assert-DiskRoom 1 '8 GiB 整镜像 golden'
}
if (-not $WithScale -and -not $WithGolden) {
    # 不带开关也可能撞上满盘，只是门槛低得多；不够就警告，不拦。
    $drive = (Get-Item -LiteralPath $scratchRoot).PSDrive
    if ($drive -and $drive.Free -lt 4GB) {
        Write-Host "注意：$($drive.Name) 盘只剩 $([math]::Round($drive.Free / 1GB, 1)) GiB，全量测试可能不够" -ForegroundColor DarkYellow
    }
}

try {

# 与 gate.sh 的 `run()` 同一条口径：先打印，再执行，失败即停。
function Invoke-Gate([string[]]$argv) {
    Write-Host "== $($argv -join ' ')"
    & $argv[0] @($argv[1..($argv.Length - 1)])
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAIL（$($argv -join ' ')）" -ForegroundColor Red
        exit 1
    }
}

# 1) 索引里的执行位（最便宜，先跑）
#    Windows 上新建 .sh，索引里默认 100644；那边 core.filemode=false，
#    工作区 chmod 改不进索引，只有 git update-index --chmod=+x 算数。
#    挡在这里，免得等到有人直接 ./scripts/x.sh 才 Permission denied。
if (Test-Path -LiteralPath '.git') {
    Write-Host '== .sh 索引执行位（必须 100755）'
    $bad = & git ls-files -s -- '*.sh' |
        Where-Object { $_ -like '100644 *' } |
        ForEach-Object { ($_ -split "`t")[1] }
    if ($bad) {
        Write-Host '以下 .sh 在索引里不是可执行（100644）：' -ForegroundColor Red
        $bad | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
        Write-Host '  修：git update-index --chmod=+x <上面这些>' -ForegroundColor Red
        exit 1
    }
}
else {
    Write-Host '== .sh 索引执行位（跳过：不是 git 工作树）' -ForegroundColor DarkYellow
}

# 2) fmt 最便宜，失败信息最明确
Invoke-Gate @('cargo', 'fmt', '--all', '--check')

# 3) clippy
Invoke-Gate @('cargo', 'clippy', '--workspace', '--all-targets', '--', '-D', 'warnings')

# 3b) GUI（feature）也要过 clippy
#     `--workspace` 编的是不带窗口的桩，窗口那半边代码不进这条，所以单独跑。
#     从零约 100 秒，有缓存后秒级。
Invoke-Gate @('cargo', 'clippy', '-p', 'qzsfs-gui', '--features', 'gui', '--all-targets', '--', '-D', 'warnings')

# 4) test 最贵
Invoke-Gate @('cargo', 'test', '--workspace')

# 4b) 带窗口的 GUI 真跑一遍用例（上面只保证编得过、lint 干净）
Invoke-Gate @('cargo', 'test', '-p', 'qzsfs-gui', '--features', 'gui')

# 5) 依赖许可 / 来源 / 漏洞
if (Get-Command cargo-deny -ErrorAction SilentlyContinue) {
    Write-Host '== cargo deny check'
    $log = & cargo deny check 2>&1
    $code = $LASTEXITCODE
    # advisory-db 要连 GitHub。连不上不算"策略通过"，但也不该把整条门禁卡死在网络上：
    # 用本地缓存再跑一次，**并明确说缓存可能过期**。真策略问题两次都会红。
    if ($code -ne 0 -and (($log -join "`n") -match 'failed to fetch|Could not connect|RPC failed')) {
        Write-Host '   advisory-db 取不到（网络），改用本地缓存再跑；缓存可能不是最新' -ForegroundColor DarkYellow
        $log = & cargo deny --offline check 2>&1
        $code = $LASTEXITCODE
    }
    $log | ForEach-Object { Write-Host $_ }
    if ($code -ne 0) {
        Write-Host "FAIL（cargo deny check）" -ForegroundColor Red
        exit 1
    }
}
else {
    Write-Host "== cargo deny check  （跳过：没装 cargo-deny）" -ForegroundColor DarkYellow
    Write-Host "   cargo install cargo-deny --locked" -ForegroundColor DarkYellow
}

# 6) 稀疏属性实测
#
# docs/QZSFS-DESIGN.md 的 M0 有一条「Windows 建出来的镜像带稀疏属性」，
# 这条只有在 Windows 上才验得了（Linux 走 ftruncate 天然稀疏，由 sparse.rs 的
# SEEK_HOLE 断言覆盖）。fsutil 是唯一能直接问出这个属性的东西，
# 数值部分（物理占用 < 标称的 1/32）交给 sparse.rs，这里只管属性在不在。
if (Get-Command fsutil -ErrorAction SilentlyContinue) {
    Write-Host '== 稀疏属性（fsutil sparse queryflag）'
    $probe = Join-Path $scratchRoot 'gate-sparse-probe.qzs'
    Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    $oldPass = $env:QZSFS_PASSPHRASE
    $env:QZSFS_PASSPHRASE = 'gate-sparse-probe'
    try {
        $out = & cargo run -q -p qzsfs-cli -- create $probe --size 64M --label gate-probe 2>&1
        if ($LASTEXITCODE -ne 0) {
            $out | ForEach-Object { Write-Host $_ }
            Write-Host 'FAIL（create 失败）' -ForegroundColor Red
            exit 1
        }
        $text = ($out | ForEach-Object { "$_" }) -join "`n"
        $text | Write-Host
        if ($text -notmatch 'sparse layout active') {
            Write-Host 'FAIL（create 没有报出「稀疏已生效」）' -ForegroundColor Red
            exit 1
        }
        $flag = (& fsutil sparse queryflag $probe 2>&1 | ForEach-Object { "$_" }) -join "`n"
        if ($flag -notmatch 'sparse|稀疏') {
            Write-Host "FAIL（镜像没有稀疏属性）：$flag" -ForegroundColor Red
            exit 1
        }
        Write-Host '   ✓ 镜像带稀疏属性' -ForegroundColor Green
    }
    finally {
        $env:QZSFS_PASSPHRASE = $oldPass
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
    }
}
else {
    Write-Host '== 稀疏属性（跳过：不是 Windows，没有 fsutil）' -ForegroundColor DarkYellow
}

if ($WithGolden) {
    $env:QZ_GOLDEN_8GIB = '1'
    try { Invoke-Gate @('cargo', 'test', '--release', '-p', 'qzsfs-mkfs', 'golden') }
    finally { Remove-Item Env:\QZ_GOLDEN_8GIB -ErrorAction SilentlyContinue }
}

if ($WithScale) {
    $env:QZ_SCALE_100K = '1'
    try { Invoke-Gate @('cargo', 'test', '--release', '-p', 'qzsfs-core', '--test', 'scale', '--', '--nocapture') }
    finally { Remove-Item Env:\QZ_SCALE_100K -ErrorAction SilentlyContinue }
}

Write-Host "全部门禁通过" -ForegroundColor Green
exit 0
}
finally {
    $env:TMP = $origTmp
    $env:TEMP = $origTemp
    $env:QZ_SCRATCH_DIR = $origScratch

    # 不管上面成没成，都把旧残骸扫一遍：门禁红的时候恰恰最容易留下大镜像。
    if (-not $KeepScratch) {
        $clean = Join-Path $PSScriptRoot 'clean-scratch.ps1'
        if (Test-Path -LiteralPath $clean) {
            & $clean -Root (Get-Location).Path
        }
    }
    else {
        Write-Host "保留残骸：$scratchRoot（-KeepScratch）" -ForegroundColor DarkYellow
    }
}
