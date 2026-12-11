# 断电验收的 Windows 版（MSVC 构建）：建卷 → 后台 put → 随机时刻强杀 → recover → fsck → 校验。
#
# 两种结果都算过：落盘落在整事务边界上（读回长度合法、内容全零）；
# 或强杀早于第一笔事务提交（卷里没有这个文件）。只有 recover/fsck 报错、
# 长度不在边界上、内容有非零字节才算失败。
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
$err = Join-Path $work "cat.err"

# 8 MiB 源文件（不需要随机内容，判据是"长度合法且全零"）
$bytes = New-Object byte[] (8 * 1024 * 1024)
[IO.File]::WriteAllBytes($src, $bytes)

$fail = 0
$absent = 0
for ($i = 1; $i -le $Iters; $i++) {
    Remove-Item $img, $out, $err -ErrorAction SilentlyContinue
    & $mkfs --size 64MiB --out $img | Out-Null

    # 事务粒度按卷的 journal 容量算（core::write::txn_blocks）：frames - 16，夹在 1..=384。
    # 64 MiB 卷 256 帧 → 240 块；不能再把 128 块那个上限常量当粒度。
    $info = & $cli info --porcelain $img 2>$null
    $framesLine = $info | Where-Object { $_ -like "journal_frames=*" } | Select-Object -First 1
    if (-not $framesLine) { throw "读不到 journal_frames（qzsfs info --porcelain）" }
    $frames = [uint64]($framesLine -replace "^journal_frames=", "")
    $opsLine = $info | Where-Object { $_ -like "write_ops=*" } | Select-Object -First 1
    $ops0 = if ($opsLine) { [uint64]($opsLine -replace "^write_ops=", "") } else { $null }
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
    $cat = Start-Process -FilePath $cli -ArgumentList @("cat", $img, "/big.bin") -PassThru -NoNewWindow -Wait -RedirectStandardOutput $out -RedirectStandardError $err
    if ($cat.ExitCode -ne 0) {
        # 强杀落在第一笔事务提交之前是合法结果：卷里没有这个名字，等价于 put 从未发生。
        # fsck 刚刚已经干净，所以这件事只能由"提交前被杀"解释，不是损坏。
        $msg = if (Test-Path -LiteralPath $err) { Get-Content -LiteralPath $err -Raw } else { "" }
        if ($msg -match 'path does not exist') {
            # 名字不在，配合 write_ops 判断是"没提交"还是"提交了却丢了"。
            $nowLine = & $cli info --porcelain $img 2>$null | Where-Object { $_ -like "write_ops=*" } | Select-Object -First 1
            $opsNow = if ($nowLine) { [uint64]($nowLine -replace "^write_ops=", "") } else { $null }
            if ($null -ne $ops0 -and $null -ne $opsNow -and $opsNow -gt $ops0) {
                Write-Host "第 $i 次：文件不存在，但 write_ops 从 $ops0 涨到 $opsNow —— 已提交的写入丢了"
                $fail++
                break
            }
            $absent++
            continue
        }
        Write-Host "第 $i 次：cat 失败（exit $($cat.ExitCode)）`n$msg"
        $fail++
        break
    }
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
    $committed = $Iters - $absent
    Write-Host "Windows 断电 $Iters 次：每次 recover 后 fsck 干净。"
    Write-Host "  $committed 次落在事务提交之后：读回长度合法且内容全零。"
    Write-Host "  $absent 次落在第一笔事务提交之前：卷里没有 /big.bin，等价于 put 从未发生。"
} else {
    exit 1
}
