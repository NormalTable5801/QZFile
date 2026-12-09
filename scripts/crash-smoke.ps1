# 断电验收的 Windows 版（MSVC 构建）：建卷 → 后台 put → 随机时刻强杀 → recover → fsck → 校验。
#
#   .\scripts\crash-smoke.ps1 -Iters 20
# 需要先 cargo build --release -p qzsfs-cli -p qzsfs-mkfs。
param(
    [int]$Iters = 20,
    [string]$BinDir = "target\release"
)

$ErrorActionPreference = "Stop"
$env:QZSFS_PASSPHRASE = "qzsfs-test"
$mkfs = Join-Path $BinDir "mini-mkfs.exe"
$cli = Join-Path $BinDir "qzsfs.exe"
if (-not (Test-Path $mkfs) -or -not (Test-Path $cli)) {
    throw "找不到 $mkfs / $cli，先 cargo build --release"
}

$work = Join-Path $env:TEMP ("qz-crash-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work | Out-Null
$img = Join-Path $work "c.img"
$src = Join-Path $work "src.bin"
$out = Join-Path $work "out.bin"

# 8 MiB 源文件（不需要随机内容，判据是"长度合法且全零"）
$bytes = New-Object byte[] (8 * 1024 * 1024)
[IO.File]::WriteAllBytes($src, $bytes)

$fail = 0
for ($i = 1; $i -le $Iters; $i++) {
    Remove-Item $img, $out -ErrorAction SilentlyContinue
    & $mkfs --size 64MiB --out $img | Out-Null

    # 事务粒度按卷的 journal 容量算（core::write::txn_blocks）：frames - 16，夹在 1..=384。
    # 64 MiB 卷 256 帧 → 240 块；不能再把 128 块那个上限常量当粒度。
    $info = & $cli info --porcelain $img 2>$null
    $framesLine = $info | Where-Object { $_ -like "journal_frames=*" } | Select-Object -First 1
    if (-not $framesLine) { throw "读不到 journal_frames（qzsfs info --porcelain）" }
    $frames = [uint64]($framesLine -replace "^journal_frames=", "")
    $txb = [uint64][Math]::Max(1, [Math]::Min(384, [int64]$frames - 16))
    $txbBytes = $txb * 4096

    $p = Start-Process -FilePath $cli -ArgumentList @("put", $img, "/big.bin", $src) -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds (Get-Random -Minimum 20 -Maximum 300)
    if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }

    $rec = & $cli recover $img 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "第 $i 次：recover 失败`n$rec"
        $fail++; break
    }
    $scan = & $cli fsck $img 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "第 $i 次：fsck 不干净`n$scan"
        $fail++; break
    }

    # 二进制输出必须走 Start-Process 重定向；PowerShell 的 `>` 会按文本行改写
    $cat = Start-Process -FilePath $cli -ArgumentList @("cat", $img, "/big.bin") -PassThru -NoNewWindow -Wait -RedirectStandardOutput $out
    if ($cat.ExitCode -ne 0) { Write-Host "第 $i 次：cat 失败"; $fail++; break }
    $n = (Get-Item $out).Length
    # 合法边界两类：整事务（$txb 块）；或 put 的 4 MiB 调用末尾的余数（4 MiB 切不整时）。
    $step = 4194304
    $aligned = (($n % $txbBytes) -eq 0) -or ((($n % $step) % $txbBytes) -eq 0) -or ($n -eq $bytes.Length)
    if ($n -gt $bytes.Length -or ($n % 4096) -ne 0 -or -not $aligned) {
        Write-Host "第 $i 次：读回 $n 字节，落在整事务（$txb 块 = $txbBytes 字节）边界之外"
        $fail++; break
    }
    $content = [IO.File]::ReadAllBytes($out)
    $nonzero = $false
    foreach ($b in $content) { if ($b -ne 0) { $nonzero = $true; break } }
    if ($nonzero) {
        Write-Host "第 $i 次：读回内容里有非零字节"
        $fail++; break
    }
}

Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
if ($fail -eq 0) {
    Write-Host "Windows 断电 $Iters 次：每次 recover 后 fsck 干净、读回长度合法且全零"
} else {
    exit 1
}
