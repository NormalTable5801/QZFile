// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsbox` 命令行：无网络、无后台、单文件（QZSBOX §11 M3）。
//!
//! 只做四件事：参数解析、文件落盘（临时文件 + 原子改名）、口令来源、退出码。
//! 所有"怎么算"都在 `qzsbox-core`，所有"怎么加解密"都在 `qzsbox-crypto`。
//!
//! 口令只从**文件**或**环境变量**来，不从命令行参数来：`argv` 会进 `ps` 与 shell 历史。

// 平台范围：Windows / Linux。第三种目标在这里红。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qzsbox_core::{
    BoxError, KeyFile, Meta, Params, SealSecrets, decode_enc, decode_sign, encode_enc, encode_sign,
    fingerprint, identity_tag, inspect, open_with_progress, seal_with_progress,
};
use qzsbox_format::PREFIX_LEN;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

const USAGE: &str = "\
qzsbox 0.1.0 — 公钥信封（QZSBOX v1）

用法：
  qzsbox keygen   --out <私钥文件> [--name <名字>] [--force]
  qzsbox export-pub --key <私钥文件> [--json]
  qzsbox seal     --to <收件人公钥文件> --in <文件> --out <胶囊> [--force] [--progress=jsonl]
  qzsbox open     --key <私钥文件> --in <胶囊> --out <文件> [--force] [--progress=jsonl]
  qzsbox inspect  <胶囊> [--json]
  qzsbox version | help

口令：
  用 --passphrase-fd <n>（读一帧 [u32 LE len][bytes]，GUI 走这条）、
  --passphrase-file <文件>（取第一行），或环境变量 QZSBOX_PASSPHRASE。
  不接受把口令写进命令行参数，避免口令进入 ps 与 shell 历史。

进度：
  --progress=jsonl 时，每块往 stderr 写一行 JSON：t=progress、done、total（节流 200 ms）。
  GUI 解析这些行画进度条；其余 stderr 行照旧是给人看的提示。

退出码：0 成功 / 1 用法 / 2 I/O / 3 认证失败 / 4 密钥不匹配 / 5 解锁失败 / 6 格式 / 7 状态冲突
";

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("qzsbox: {err}");
            if err.exit_code() == 1 {
                eprintln!("\n{USAGE}");
            }
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(argv: &[String]) -> Result<(), BoxError> {
    let Some(command) = argv.first() else {
        print!("{USAGE}");
        return Ok(());
    };

    if matches!(command.as_str(), "help" | "--help" | "-h") {
        print!("{USAGE}");
        return Ok(());
    }

    let args = Args::parse(&argv[1..])?;
    match command.as_str() {
        "version" | "--version" | "-V" => {
            println!("qzsbox 0.1.0 （QZFile / QZSBOX01 格式 v1）");
            Ok(())
        }
        "keygen" => cmd_keygen(&args),
        "export-pub" => cmd_export_pub(&args),
        "seal" => cmd_seal(&args),
        "open" => cmd_open(&args),
        "inspect" => cmd_inspect(&args),
        other => Err(BoxError::Usage(format!("未知子命令 {other}"))),
    }
}

// ── 进度 ────────────────────────────────────────────────────────────────

/// 机器可读的进度行：**只有一行一条 JSON**，GUI 认 `t=progress` 的行，
/// 其余 stderr 仍当作人话展示。
///
/// 节流 200 ms：4 MiB 一块，1 GiB 是 256 块；不节流的话小文件也会刷出一屏。
/// 最后一块（`done == total`）无条件写，保证 GUI 能收到 100%。
struct JsonProgress {
    enabled: bool,
    last: std::time::Instant,
}

impl JsonProgress {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            last: std::time::Instant::now(),
        }
    }

    fn report(&mut self, done: u64, total: u64) {
        if !self.enabled {
            return;
        }
        if done != total && self.last.elapsed().as_millis() < 200 {
            return;
        }
        self.last = std::time::Instant::now();
        eprintln!("{{\"t\":\"progress\",\"done\":{done},\"total\":{total}}}");
    }

    /// 收尾补一条 100%：块循环没跑（空文件）时也能让进度条到头。
    fn finish(&mut self, total: u64) {
        if self.enabled {
            eprintln!("{{\"t\":\"progress\",\"done\":{total},\"total\":{total}}}");
        }
    }
}

// ── 参数 ────────────────────────────────────────────────────────────────

struct Args {
    values: BTreeMap<String, String>,
    switches: BTreeMap<String, bool>,
    positional: Vec<String>,
}

impl Args {
    fn parse(argv: &[String]) -> Result<Self, BoxError> {
        const SWITCHES: [&str; 3] = ["--force", "--json", "--help"];
        let mut values = BTreeMap::new();
        let mut switches = BTreeMap::new();
        let mut positional = Vec::new();

        let mut index = 0;
        while index < argv.len() {
            let arg = &argv[index];
            if arg.starts_with("--") {
                if SWITCHES.contains(&arg.as_str()) {
                    switches.insert(arg.clone(), true);
                    index += 1;
                    continue;
                }
                // `--passphrase-fd=0` 与 `--passphrase-fd 0` 都要认：
                // GUI / 脚本习惯前者，人敲习惯后者。带 `=` 时**不能**再吃下一个 token。
                if let Some((key, value)) = arg.split_once('=') {
                    values.insert(key.to_string(), value.to_string());
                    index += 1;
                    continue;
                }
                let value = argv
                    .get(index + 1)
                    .ok_or_else(|| BoxError::Usage(format!("{arg} 缺少取值")))?;
                values.insert(arg.clone(), value.clone());
                index += 2;
                continue;
            }
            positional.push(arg.clone());
            index += 1;
        }
        Ok(Self {
            values,
            switches,
            positional,
        })
    }

    fn value(&self, key: &str) -> Result<&str, BoxError> {
        self.values
            .get(key)
            .map(String::as_str)
            .ok_or_else(|| BoxError::Usage(format!("缺少 {key}")))
    }

    fn optional(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    fn switch(&self, key: &str) -> bool {
        self.switches.contains_key(key)
    }

    /// `--progress=jsonl`（或 `--progress jsonl`）时给 GUI 吐进度行。
    fn progress_jsonl(&self) -> bool {
        self.optional("--progress") == Some("jsonl")
    }

    fn force(&self) -> bool {
        self.switch("--force")
    }
}

// ── 口令与随机源 ────────────────────────────────────────────────────────

/// 口令来源，优先级：fd（H4 的 GUI 通道）> 文件 > 环境变量。
///
/// fd 一条是给 `qzsfs-gui` 用的：它把 socketpair 的一端塞成本进程的 stdin（fd 0），
/// 另一端交给 `qzsfs-unlock` 小窗，**GUI 自己不写一个字节**。
/// 帧格式 `[u32 LE len][bytes]`（上限 1024 B）与 `qzsfs` 共用 `qzsfs_format::pass_frame`。
fn passphrase(args: &Args) -> Result<Vec<u8>, BoxError> {
    if let Some(raw) = args.optional("--passphrase-fd") {
        let fd: i32 = raw
            .parse()
            .map_err(|_| BoxError::Usage("--passphrase-fd 要一个非负整数".into()))?;
        if fd < 0 {
            return Err(BoxError::Usage("--passphrase-fd 要一个非负整数".into()));
        }
        // 只有 fd 0 能直接当读端；1/2 是写端，要按路径重开（`Stdout` 没实现 `Read`）。
        // Windows 没有 /proc/self/fd（G2）：那边只认 0——GUI 递过来的通道就是 0。
        let mut reader: Box<dyn Read> = if fd == 0 {
            Box::new(std::io::stdin())
        } else {
            #[cfg(unix)]
            {
                Box::new(File::open(format!("/proc/self/fd/{fd}"))?)
            }
            #[cfg(windows)]
            {
                return Err(BoxError::Usage(format!(
                    "--passphrase-fd={fd}：Windows 上只支持 0（stdin）"
                )));
            }
        };
        let bytes = qzsfs_format::pass_frame::read_frame(&mut reader)
            .map_err(|e| BoxError::Io(std::io::Error::other(format!("读口令帧失败：{e}"))))?;
        return Ok(zeroize::Zeroizing::new(bytes).to_vec());
    }
    if let Some(path) = args.optional("--passphrase-file") {
        let text = fs::read_to_string(path)?;
        let line = text.lines().next().unwrap_or("");
        return Ok(line.as_bytes().to_vec());
    }
    if let Ok(value) = std::env::var("QZSBOX_PASSPHRASE") {
        return Ok(value.into_bytes());
    }
    Err(BoxError::Usage(
        "需要口令：--passphrase-file <文件> 或环境变量 QZSBOX_PASSPHRASE".into(),
    ))
}

fn rng() -> Result<ChaCha20Rng, BoxError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| BoxError::Io(std::io::Error::other(format!("系统熵源不可用：{e}"))))?;
    Ok(ChaCha20Rng::from_seed(seed))
}

// ── 子命令 ──────────────────────────────────────────────────────────────

fn cmd_keygen(args: &Args) -> Result<(), BoxError> {
    let out = PathBuf::from(args.value("--out")?);
    let name = args.optional("--name").unwrap_or("");
    if name.len() > qzsbox_core::NAME_MAX {
        return Err(BoxError::Usage("--name 超过 255 字节".into()));
    }
    guard_target(&out, args.force())?;

    let passphrase = passphrase(args)?;
    let mut rng = rng()?;
    let key = KeyFile::generate(&mut rng, name, KeyFile::now());
    let bytes = key.to_bytes(&passphrase, Params::V1, &mut rng)?;

    write_atomic(&out, &bytes)?;

    let tag = identity_tag(&key.enc_public, &key.sign_public);
    eprintln!("已生成私钥文件：{}", out.display());
    eprintln!("指纹：{}", fingerprint(tag));
    eprintln!("公钥：qzsbox export-pub --key {}", out.display());
    Ok(())
}

fn cmd_export_pub(args: &Args) -> Result<(), BoxError> {
    let key_path = PathBuf::from(args.value("--key")?);
    let identity = load_identity(&key_path, &passphrase(args)?)?;
    let tag = identity_tag(&identity.enc_public, &identity.sign_public);

    let enc = encode_enc(&identity.enc_public)?;
    let sign = encode_sign(&identity.sign_public)?;

    if args.switch("--json") {
        println!(
            "{{\"enc\":\"{enc}\",\"sign\":\"{sign}\",\"fingerprint\":\"{}\"}}",
            fingerprint(tag)
        );
    } else {
        // 两行就是全部：指纹绑两者，只给一半等于没给（SPEC §11）
        println!("{enc}");
        println!("{sign}");
        eprintln!("指纹：{}", fingerprint(tag));
    }
    Ok(())
}

fn cmd_seal(args: &Args) -> Result<(), BoxError> {
    let to_path = PathBuf::from(args.value("--to")?);
    let in_path = PathBuf::from(args.value("--in")?);
    let out_path = PathBuf::from(args.value("--out")?);
    guard_target(&out_path, args.force())?;

    let (enc_public, sign_public) = read_recipient(&to_path)?;
    let recipient = qzsbox_core::Recipient {
        enc_public,
        tag: identity_tag(&enc_public, &sign_public),
    };

    let metadata = fs::metadata(&in_path)?;
    let plaintext_len = metadata.len();

    let mut meta = Meta {
        name: in_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        mtime: metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs()),
        mode: file_mode(&metadata),
        note: String::new(),
        sender_hint: String::new(),
    };
    if meta.name.is_empty() {
        meta.name = "data".into();
    }

    let mut source = File::open(&in_path)?;
    let mut secrets_rng = rng()?;
    let secrets = SealSecrets::random(&mut secrets_rng);

    let mut progress = JsonProgress::new(args.progress_jsonl());
    let bytes = write_with_temp(&out_path, |sink| {
        seal_with_progress(
            &mut source,
            sink,
            &recipient,
            plaintext_len,
            Some(&meta),
            &secrets,
            |done, total| progress.report(done, total),
        )?;
        // 胶囊本身不携带"明文权限"：mode 是给 open 之后的那个文件用的。
        Ok(None)
    })?;
    progress.finish(plaintext_len);

    eprintln!(
        "已生成胶囊：{}（{bytes} B，明文 {plaintext_len} B）",
        out_path.display()
    );
    Ok(())
}

fn cmd_open(args: &Args) -> Result<(), BoxError> {
    let key_path = PathBuf::from(args.value("--key")?);
    let in_path = PathBuf::from(args.value("--in")?);
    let out_path = PathBuf::from(args.value("--out")?);
    guard_target(&out_path, args.force())?;

    let key_file = load_identity(&key_path, &passphrase(args)?)?;
    let identity = qzsbox_core::Identity::from(&key_file);
    let sealed_len = fs::metadata(&in_path)?.len();
    let mut source = File::open(&in_path)?;

    let mut plaintext_len = 0;
    let mut progress = JsonProgress::new(args.progress_jsonl());
    write_with_temp(&out_path, |sink| {
        let summary =
            open_with_progress(&mut source, sealed_len, sink, &identity, |done, total| {
                progress.report(done, total)
            })?;
        plaintext_len = summary.plaintext_len;
        // 权限位跟着明文走：胶囊里记的是封之前的 mode，解封之后还原它。
        Ok(summary.meta.as_ref().map(|m| m.mode))
    })?;
    progress.finish(plaintext_len);

    // ERRORS §4.1 的固定文案：只说认证，不说来源
    println!("认证通过：内容完整、未被篡改（{plaintext_len} B）");
    Ok(())
}

fn cmd_inspect(args: &Args) -> Result<(), BoxError> {
    let path = args
        .positional
        .first()
        .map(PathBuf::from)
        .ok_or_else(|| BoxError::Usage("inspect 需要胶囊路径".into()))?;

    // 只读到前缀长度为止：短于 176 B 时不能让 I/O 先报错，
    // 否则 §9 第 1 步的"码 6（连头都不完整）"就变成了码 2。
    let mut file = File::open(&path)?;
    let actual_len = file.metadata()?.len();
    let mut prefix = Vec::with_capacity(PREFIX_LEN);
    (&mut file)
        .take(PREFIX_LEN as u64)
        .read_to_end(&mut prefix)?;
    let info = inspect(&prefix, actual_len)?;

    if args.switch("--json") {
        println!(
            "{{\"format\":\"qzsbox\",\"version\":1,\"capsule_type\":1,\"plaintext_len\":{},\"meta_len\":{},\"chunks\":{},\"total_len\":{},\"recipient_tag\":\"{}\",\"ephemeral_pub\":\"{}\",\"source\":\"anonymous\"}}",
            info.plaintext_len,
            info.meta_len,
            info.n_chunks,
            info.total_len,
            hex(&info.recipient_tag),
            hex(&info.ephemeral_pub)
        );
    } else {
        println!("格式：QZSBOX v1（匿名投递：无法验证来源）");
        println!("指纹：{}", fingerprint(info.recipient_tag));
        println!("明文长度：{} B", info.plaintext_len);
        println!(
            "元数据：{}",
            if info.meta_len == 0 {
                "无".to_string()
            } else {
                format!("{} B 密文", info.meta_len)
            }
        );
        println!("块数：{} × 65536 B", info.n_chunks);
        println!("胶囊长度：{} B", info.total_len);
    }
    Ok(())
}

// ── 文件与身份 ──────────────────────────────────────────────────────────

fn load_identity(path: &Path, passphrase: &[u8]) -> Result<KeyFile, BoxError> {
    let bytes = fs::read(path)?;
    KeyFile::from_bytes(&bytes, passphrase)
}

fn read_recipient(path: &Path) -> Result<([u8; 32], [u8; 32]), BoxError> {
    let text = fs::read_to_string(path)?;
    let mut enc = None;
    let mut sign = None;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if enc.is_none()
            && let Ok(key) = decode_enc(line)
        {
            enc = Some(key);
            continue;
        }
        if sign.is_none()
            && let Ok(key) = decode_sign(line)
        {
            sign = Some(key);
            continue;
        }
        return Err(BoxError::BadPublicKey);
    }
    match (enc, sign) {
        (Some(e), Some(s)) => Ok((e, s)),
        _ => Err(BoxError::Usage(
            "收件人文件必须包含两行：加密公钥与签名公钥（由 export-pub 生成）".into(),
        )),
    }
}

fn file_mode(metadata: &fs::Metadata) -> u16 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (metadata.permissions().mode() & 0o777) as u16
    }
    // Windows 没有 POSIX 模式位：取一个固定 644，落盘时 `set_permissions` 也不会用到它。
    // 写 `cfg(windows)` 而不是 `cfg(not(unix))`——后者会把未知平台当成 Windows（F1）。
    #[cfg(windows)]
    {
        let _ = metadata;
        0o644
    }
}

fn guard_target(path: &Path, force: bool) -> Result<(), BoxError> {
    if !force && path.exists() {
        return Err(BoxError::TargetExists);
    }
    Ok(())
}

/// 写临时文件 → fsync → 原子改名。任何一步失败都把临时文件删掉，不留半个产物。
///
/// 闭包可以带回一个 `Option<u16>`：那是 meta 里记的 POSIX 权限位，
/// 在**改名之前**落到临时文件上，最终文件不会有"一段时间权限不对"的窗口。
/// 键生成与封装返回 `None`（它们的产物本身不携带明文权限）。
fn write_with_temp<F>(target: &Path, write: F) -> Result<u64, BoxError>
where
    F: FnOnce(&mut File) -> Result<Option<u16>, BoxError>,
{
    sweep_stale_temps(target);
    let temp = temp_path(target);
    let result = (|| -> Result<(u64, Option<u16>), BoxError> {
        let mut file = File::create(&temp)?;
        let mode = write(&mut file)?;
        file.sync_all()?;
        if let Some(mode) = mode {
            apply_mode(&temp, mode)?;
        }
        let len = file.metadata()?.len();
        drop(file);
        Ok((len, mode))
    })();

    match result {
        Ok((len, _)) => {
            fs::rename(&temp, target)?;
            // 目录项也要落盘，否则掉电后可能只剩临时名。
            // 这一句失败不算错：有些文件系统（如部分 FUSE）不支持对目录 fsync。
            if let Some(parent) = target.parent()
                && let Ok(dir) = File::open(parent)
            {
                let _ = dir.sync_all();
            }
            Ok(len)
        }
        Err(err) => {
            let _ = fs::remove_file(&temp);
            Err(err)
        }
    }
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<(), BoxError> {
    write_with_temp(target, |file| {
        file.write_all(bytes)?;
        Ok(None)
    })?;
    Ok(())
}

/// 把 meta 里的权限位落到临时文件上。
///
/// 语义（`docs/QZSBOX-SPEC.md` §3）：Unix 上就是 POSIX 权限位，`open` 原样还原；
/// Windows 没有权限位，只有只读属性——`& 0o444 == 0`（三个读位全关）映射成只读，
/// 其余**明确忽略**，不假装做到了。
fn apply_mode(path: &Path, mode: u16) -> Result<(), BoxError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode & 0o777)))?;
    }
    #[cfg(windows)]
    {
        if mode & 0o444 == 0 {
            let mut perms = fs::metadata(path)?.permissions();
            perms.set_readonly(true);
            fs::set_permissions(path, perms)?;
        }
    }
    Ok(())
}

/// 清理同目录下超龄的 `.<name>.qzsbox-tmp-*`。
///
/// 它们只可能来自"进程被 Ctrl-C / 掉电打断"：正常路径要么改名成功、要么自己删掉。
/// 这里**不装信号处理**——qzsbox 需要的是"崩了不自伤"，不是"优雅退出"；
/// 24 小时是留给"用户正在跑同一个目标"的余量，不是超时。
fn sweep_stale_temps(target: &Path) {
    const MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "out".into());
    let prefix = format!(".{name}.qzsbox-tmp-");
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(text) = file_name.to_str() else {
            continue;
        };
        if !text.starts_with(&prefix) {
            continue;
        }
        let old = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > MAX_AGE);
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// 临时文件名里的序号：同进程内单调递增，保证两次写同一个目标不撞名
/// （时间戳只负责跨进程区分，时钟精度不该被当成唯一性来源）。
static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn temp_path(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "out".into());
    // 带时间戳：pid 会被复用，光靠 pid 撞不出名字，却会撞上"上一次同一个 pid 留下的垃圾"。
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = format!(".{name}.qzsbox-tmp-{}-{stamp}-{seq}", std::process::id());
    target.with_file_name(temp)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// 临时名必须是隐藏文件、带 pid，且同进程两次调用不重名。
    #[test]
    fn temp_names_are_unique_and_hidden() {
        let target = Path::new("out.bin");
        let a = temp_path(target);
        let b = temp_path(target);
        assert_ne!(a, b);

        let name = a.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(".out.bin.qzsbox-tmp-"), "{name}");
        assert!(name.contains(&std::process::id().to_string()), "{name}");
    }

    /// 24 h 是"留给正在跑的进程"的余量：刚写出来的临时文件绝不能被别人清掉。
    #[test]
    fn sweep_keeps_fresh_temps_and_other_files() {
        let dir = std::env::temp_dir().join(format!("qzsbox-sweep-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("data.bin");
        let fresh = dir.join(".data.bin.qzsbox-tmp-1-2-3");
        let other = dir.join("keep.txt");
        fs::write(&fresh, b"x").unwrap();
        fs::write(&other, b"x").unwrap();

        sweep_stale_temps(&target);

        assert!(fresh.exists(), "不到 24 h 的临时文件不该被删");
        assert!(other.exists(), "别的文件更不该动");
        let _ = fs::remove_dir_all(&dir);
    }
}
