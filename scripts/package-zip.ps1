# QZFile Windows 便携包（F12）
#
# 只做"往自己机器上装"的那一份：解压即用的目录 + zip。
# 不内置 WinFsp、不打 MSI（MSI 是后置项）：WinFsp 是**前置依赖**，
# 且 `winfsp` / `winfsp-sys` 两个 Rust 绑定是 GPL-3.0 静态链进产物——
# 仓库已按 GPL-3.0-or-later 发布：带出去的每个包都必须同时附 LICENSE 与 THIRD-PARTY-NOTICES.md（README §许可）。
#
# VC++ 运行时按导入表拷进包内：exe 用动态 CRT，干净机器上没有 Redistributable 会缺 DLL。
#
# 用法：
#   pwsh scripts/package-zip.ps1
#   pwsh scripts/package-zip.ps1 -Out D:\dist
#
# 退出码：0 成功；1 构建失败；2 环境不对（不是 Windows / 缺 cargo）。

[CmdletBinding()]
param(
    [string]$Out = "",
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 没有 $IsWindows（它只存在于 pwsh 6+）。
if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
    Write-Host "这是 Windows 侧打包脚本" -ForegroundColor Red
    exit 2
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $Out) { $Out = Join-Path $root 'dist' }
Set-Location $root

# 按行读，不能 -Raw：整份 Cargo.toml 会变成一个字符串，`^version` 只在开头才匹配，
# 匹配不到就悄悄退回写死的默认版本，包名会和 tag 对不上。读不到就报错，别猜。
$versionMatch = Get-Content -LiteralPath 'Cargo.toml' -Encoding utf8 |
    Select-String -Pattern '^version\s*=\s*"([^"]+)"' |
    Select-Object -First 1
if (-not $versionMatch) { throw '读不到 workspace 版本：Cargo.toml 里没有顶格的 version = "..."' }
$version = $versionMatch.Matches[0].Groups[1].Value

$triple = (rustc -vV | Select-String '^host:').Line.Split(':')[1].Trim()
$name = "QZFile-$version-$triple"
$stage = Join-Path $Out $name
$zip = Join-Path $Out "$name.zip"

if (-not $SkipBuild) {
    Write-Host "== cargo build --release（六个二进制 + GUI）"
    # GUI 必须带 feature；顺序上先测试后编 GUI（README"开始"那节），这里直接编。
    & cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-agent -p qzsfs-winfsp -p qzsfs-unlock
    if ($LASTEXITCODE -ne 0) { exit 1 }
    & cargo build --release -p qzsfs-gui --features gui
    if ($LASTEXITCODE -ne 0) { exit 1 }
}

if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$bins = @('qzsfs.exe', 'qzsbox.exe', 'qzsfs-agent.exe', 'qzsfs-winfsp.exe', 'qzsfs-unlock.exe', 'qzsfs-gui.exe')
foreach ($b in $bins) {
    $src = Join-Path $root "target\release\$b"
    if (-not (Test-Path -LiteralPath $src)) { Write-Host "缺产物：$src" -ForegroundColor Red; exit 1 }
    Copy-Item -LiteralPath $src -Destination $stage
}

# GUI 的桩只有 129 KB；真界面 7 MB 以上。别把桩打进包里。
$gui = Get-Item -LiteralPath (Join-Path $stage 'qzsfs-gui.exe')
if ($gui.Length -lt 1MB) {
    Write-Host "qzsfs-gui.exe 只有 $([math]::Round($gui.Length/1KB)) KB，是桩不是界面——重建时忘了 --features gui？" -ForegroundColor Red
    exit 1
}

# ── VC++ 运行时：按导入表实际引用的清单拷 ──
# 系统自带的（kernel32 / user32 / opengl32 / ucrt api-set）不在此列。
$vcRuntime = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll', 'concrt140.dll')
$needed = @()
foreach ($b in $bins) {
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes((Join-Path $stage $b)))
    foreach ($dll in $vcRuntime) {
        if ($text.IndexOf($dll, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $needed -notcontains $dll) {
            $needed += $dll
        }
    }
}
foreach ($dll in $needed) {
    $src = Join-Path $env:SystemRoot "System32\$dll"
    if (-not (Test-Path -LiteralPath $src)) {
        Write-Host "缺 $dll（$src）：装 Visual C++ 2015-2022 Redistributable (x64) 再打包" -ForegroundColor Red
        exit 1
    }
    Copy-Item -LiteralPath $src -Destination $stage
}
Write-Host "== VC++ 运行时（包内）：$($needed -join ', ')"

Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $root 'README.zh-CN.md') -Destination $stage
if (Test-Path -LiteralPath (Join-Path $root 'docs')) {
    Copy-Item -LiteralPath (Join-Path $root 'docs') -Destination $stage -Recurse
}
# 分发义务：GPL-3.0 全文 + 第三方许可（WinFsp 绑定 GPL-3.0、四个内嵌字体），
# START-HERE 里点了名，就必须真的打进去。
foreach ($f in @('LICENSE', 'THIRD-PARTY-NOTICES.md')) {
    $src = Join-Path $root $f
    if (-not (Test-Path -LiteralPath $src)) { Write-Host "缺许可文件：$src" -ForegroundColor Red; exit 1 }
    Copy-Item -LiteralPath $src -Destination $stage
}
if (Test-Path -LiteralPath (Join-Path $root 'LICENSES')) {
    Copy-Item -LiteralPath (Join-Path $root 'LICENSES') -Destination $stage -Recurse
}

@"
QZFile $version ($triple)

前置（自行安装，本包不含）：
  WinFsp 2.x —— MSI 在 https://github.com/winfsp/winfsp 的 Releases 里。
  装在非默认目录也能找到；找不到时 qzsfs mount 会说明原因再退出，也可以
  设 WINFSP_ROOT，或把它的 bin 目录加进 PATH。

包内已带：
  VC++ 运行时 $($needed -join ' / ')，与 exe 同目录，不要单独挪走。

先跑：
  .\qzsfs.exe --help
  .\qzsfs-gui.exe

校验和见 SHA256SUMS.txt。
按 GPL-3.0 分发，随包的 THIRD-PARTY-NOTICES.md 与 LICENSES/ 必须保留。
"@ | Set-Content -LiteralPath (Join-Path $stage 'START-HERE.txt') -Encoding utf8

# 校验和只覆盖 exe：文档改一个字就变，没有比对价值。
Get-ChildItem -LiteralPath $stage -Filter '*.exe' | Sort-Object Name | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name
} | Set-Content -LiteralPath (Join-Path $stage 'SHA256SUMS.txt') -Encoding ascii

if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -LiteralPath $stage -DestinationPath $zip -CompressionLevel Optimal

$size = [math]::Round((Get-Item -LiteralPath $zip).Length / 1MB, 1)
Write-Host ""
Write-Host "目录：$stage"
Write-Host "压缩包：$zip（$size MiB）"
exit 0
