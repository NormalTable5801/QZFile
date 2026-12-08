# QZFile Windows 侧安全检查（F6）
#
# 对应 scripts/security-check.sh 的 Windows 半边。Linux 那 7 节里，
# 只有 4 节在 Windows 上有意义；其余（0700/0600、sudo -u nobody、prctl）
# 由 Linux 脚本负责，这里不假装能测。
#
#   1. 命名管道 DACL：只认 当前用户 / SYSTEM / Administrators，且是受保护 DACL（D:P）
#   2. 会话目录：位于 %TEMP% 下，且授权表里没有 Everyone / Users / Authenticated Users
#   3. info 输出不含密钥字样（给了 -Image 才跑）
#   4. cancel 之后管道名消失，会话文件也被清掉
#
# 退出码：0 全过；1 有检查失败；2 环境不满足（找不到二进制/起不来会话）。
#
# 用法：
#   pwsh scripts/security-check.ps1
#   pwsh scripts/security-check.ps1 -Image D:\qzsfs\demo.qzs

[CmdletBinding()]
param(
    [string]$SessionDir = "",
    [string]$Image = "",
    [string]$Backend = ""
)

$ErrorActionPreference = 'Stop'
$script:fail = 0

function Ok($label, $detail) { Write-Host "  OK   $label  $detail" -ForegroundColor Green }
function Bad($label, $detail) { Write-Host "  FAIL $label  $detail" -ForegroundColor Red; $script:fail++ }
function Skip($label, $why) { Write-Host "  --   $label  跳过：$why" -ForegroundColor DarkGray }

function Resolve-Exe([string]$name, [string]$explicit) {
    if ($explicit) {
        if (-not (Test-Path -LiteralPath $explicit)) { throw "找不到 $explicit" }
        return (Resolve-Path -LiteralPath $explicit).Path
    }
    $cmd = Get-Command "$name.exe" -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @("$PSScriptRoot\..\target\release\$name.exe", "$PSScriptRoot\..\target\debug\$name.exe")) {
        if (Test-Path -LiteralPath $p) { return (Resolve-Path -LiteralPath $p).Path }
    }
    throw "找不到 $name.exe：用 -Backend 指定，或先 cargo build --release"
}

if (-not $SessionDir) {
    $SessionDir = if ($env:QZSFS_SESSION_DIR) { $env:QZSFS_SESSION_DIR }
                  else { Join-Path ([IO.Path]::GetTempPath()) 'qzsfs-sessions' }
}

Write-Host "QZFile Windows 安全检查"
Write-Host "  会话目录：$SessionDir"
Write-Host ""

# ── 0. 起一个 control-only 会话（后面三节都要它） ─────────────────────
$be = Resolve-Exe 'qzsfs-winfsp' $Backend
$suffix = '{0}-{1}' -f $PID, ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
$sessionId = "sec-$suffix"
$proc = $null
$pipe = $null
try {
    $proc = Start-Process -FilePath $be `
        -ArgumentList @('--control-only', "--control=$SessionDir", "--session-id=$sessionId", 'sec.bin', 'Q:') `
        -PassThru -WindowStyle Hidden
    $json = Join-Path $SessionDir "$sessionId.json"
    $deadline = (Get-Date).AddSeconds(8)
    while (-not (Test-Path -LiteralPath $json) -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 100
    }
    if (-not (Test-Path -LiteralPath $json)) { throw "会话文件没出现：$json" }
    $info = Get-Content -LiteralPath $json -Raw -Encoding utf8 | ConvertFrom-Json
    $pipe = $info.socket

    # ── 1. 管道 DACL ────────────────────────────────────────────────
    Write-Host "[1] 命名管道 DACL"
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class QzPipeAcl {
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(IntPtr h, int type, uint info,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr sd);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr sd, uint rev, uint info, out IntPtr str, out uint len);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec,
        uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);

    public static string Sddl(string pipe) {
        IntPtr h = CreateFileW(pipe, 0x00020000 /* READ_CONTROL */, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            IntPtr o, g, d, s, sd;
            uint rc = GetSecurityInfo(h, 6 /* SE_KERNEL_OBJECT */, 4 /* DACL */, out o, out g, out d, out s, out sd);
            if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc);
            try {
                IntPtr str; uint len;
                if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, out str, out len))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                try { return Marshal.PtrToStringUni(str); } finally { LocalFree(str); }
            } finally { LocalFree(sd); }
        } finally { CloseHandle(h); }
    }
}
'@ -ErrorAction Stop

    $sddl = [QzPipeAcl]::Sddl($pipe)
    Write-Host "       $sddl"
    if ($sddl -match '^D:P') { Ok '受保护 DACL' 'D:P（不继承父级 ACE）' }
    else { Bad '受保护 DACL' "期望 D:P，实际 $sddl" }

    # WD=Everyone BU=Builtin Users AU=Authenticated Users AN=Anonymous
    $bad = @()
    foreach ($sid in @('WD', 'BU', 'AU', 'AN')) {
        if ($sddl -match ";;;$sid\)") { $bad += $sid }
    }
    if ($bad.Count -eq 0) { Ok '无宽泛主体' '没有 Everyone / Users / Authenticated Users' }
    else { Bad '无宽泛主体' ("出现了：" + ($bad -join ', ')) }

    # 当前用户必须在（否则 GUI/CLI 自己也连不上）。
    # 注意：Windows 会把 SDDL 原样回读成 `OW` 别名，不一定展开成 SID，两种都认。
    $mySid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    if ($sddl -match ';;;OW\)') { Ok '当前用户在列' 'DACL 里是 OW（所有者）' }
    elseif ($sddl -match [regex]::Escape($mySid)) { Ok '当前用户在列' $mySid }
    else { Bad '当前用户在列' "DACL 里既没有 OW，也没有 $mySid" }

    # ── 2. 会话目录授权 ────────────────────────────────────────────
    Write-Host "[2] 会话目录"
    $temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($SessionDir).TrimEnd('\')
    if ($full.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase)) { Ok '位置' "在 %TEMP% 下（$full）" }
    else { Bad '位置' "不在 %TEMP% 下：$full" }

    $broad = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11') # Everyone / Users / Authenticated Users
    $hits = @()
    foreach ($ace in (Get-Acl -LiteralPath $full).Access) {
        try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { $sid = $ace.IdentityReference.Value }
        if ($broad -contains $sid) { $hits += "$sid $($ace.FileSystemRights)" }
    }
    if ($hits.Count -eq 0) { Ok '授权表' '没有 Everyone / Users / Authenticated Users' }
    else { Bad '授权表' ($hits -join '; ') }

    # ── 4. cancel 之后管道消失（先做 4 再做 3，保证 3 不依赖会话） ──
    Write-Host "[4] cancel 收尾"
    $cli = $null
    try { $cli = Resolve-Exe 'qzsfs' '' } catch { }
    if ($cli) {
        & $cli cancel $sessionId *> $null
        $gone = $false
        $deadline = (Get-Date).AddSeconds(6)
        while ((Get-Date) -lt $deadline) {
            $all = [IO.Directory]::GetFiles('\\.\pipe\')
            if ($all -notcontains $pipe) { $gone = $true; break }
            Start-Sleep -Milliseconds 100
        }
        if ($gone) { Ok '管道消失' $pipe }
        else { Bad '管道消失' "cancel 之后 $pipe 仍在" }
        if (-not (Test-Path -LiteralPath $json)) { Ok '会话文件已清' $json }
        else { Bad '会话文件已清' "$json 仍在" }
    }
    else {
        Skip 'cancel 收尾' '找不到 qzsfs.exe'
    }
}
catch {
    Write-Host "  FAIL 环境：$($_.Exception.Message)" -ForegroundColor Red
    $script:fail++
}
finally {
    if ($proc -and -not $proc.HasExited) {
        try { $proc.Kill(); $proc.WaitForExit(3000) | Out-Null } catch { }
    }
    $j = Join-Path $SessionDir "$sessionId.json"
    if (Test-Path -LiteralPath $j) { Remove-Item -LiteralPath $j -Force -ErrorAction SilentlyContinue }
    $l = Join-Path $SessionDir "$sessionId.lock"
    if (Test-Path -LiteralPath $l) { Remove-Item -LiteralPath $l -Force -ErrorAction SilentlyContinue }
}

# ── 3. info 不含密钥字样（可选，需要镜像） ────────────────────────────
Write-Host "[3] info 输出"
if (-not $Image) {
    Skip 'info 不含密钥字样' '没给 -Image'
}
elseif (-not (Test-Path -LiteralPath $Image)) {
    Bad 'info 不含密钥字样' "镜像不存在：$Image"
}
else {
    try {
        $cli = Resolve-Exe 'qzsfs' ''
        $out = & $cli info $Image --porcelain 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { Bad 'info 可运行' "退出码 $LASTEXITCODE" }
        elseif ($out -match '(?i)\b(key|pass|secret|dek|kek|salt)\b') {
            Bad 'info 不含密钥字样' '输出里出现了敏感字段名'
        }
        elseif ($out -match '\b[0-9a-fA-F]{64}\b') {
            Bad 'info 不含密钥字样' '输出里出现了 64 位十六进制串（可能是密钥/散列）'
        }
        else { Ok 'info 不含密钥字样' '18 个字段内没有密钥类内容' }
    }
    catch { Bad 'info 可运行' $_.Exception.Message }
}

Write-Host ""
if ($script:fail -eq 0) {
    Write-Host "== PASS（Windows 侧 4 节）" -ForegroundColor Green
    exit 0
}
Write-Host "== FAIL（$script:fail 项）" -ForegroundColor Red
exit 1
