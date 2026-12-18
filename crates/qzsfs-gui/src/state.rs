// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! GUI 的状态机：卷列表、建卷表单、解锁、体检。
//!
//! 这一层**不依赖 egui**，所以能在没有显示器的机器上跑测试。UI 只做三件事：
//! 把 `App` 画出来、把点击翻译成 [`Action`]、把结果写回 `App`。
//!
//! H4 之后：**GUI 不持有口令、不派生密钥**。解锁/体检/建卷交给 `qzsfs` 子进程，
//! 口令由 `qzsfs-unlock` 写进管道；这里只解析 `--porcelain` 的结论。
//!
//! 铁律 1 的落点：容量范围与 4 KiB 对齐全部由 [`Layout::from_size_bytes`] 判，
//! 卷标上限由 `qzsfs-mkfs` 判，这里**不出现任何以校验为目的的正则或手写边界**。

use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::Instant;

use qzsfs_crypto::{SlotParams, slot_params};
use qzsfs_format::{BLOCK_SIZE, KEY_SLOTS, Layout, PlainHeader};

use crate::actions::Action;
use crate::agent::{PolicyDoc, TreeDoc};
use crate::control::Attach;
use crate::handshake::{self, Tools};

/// 明文头摘要。**不需要口令**，打开文件读第 0 块就够。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderSummary {
    pub format_ver: u32,
    pub total_blocks: u64,
    pub nominal_bytes: u64,
    pub uuid_hex: String,
    pub slots_used: usize,
    pub seq: u64,
}

/// 一个密钥槽的展示行。参数读自槽本身（不解锁）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotRow {
    pub index: usize,
    pub kind: String,
    pub params: String,
}

/// 解锁之后才看得见的部分。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodySummary {
    pub label: String,
    pub inodes: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
    pub free_bytes: u64,
    pub journal_pending: bool,
    pub write_ops: u64,
}

/// 一次体检的结果行。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckView {
    pub clean: bool,
    pub issues: usize,
    pub inodes: u64,
    pub dirs: u64,
    pub files: u64,
    pub data_blocks: u64,
}

/// 卷在界面上的那一行。`unlocked` 为空表示只知道明文头。
#[derive(Debug, Clone)]
pub struct VolumeView {
    pub path: PathBuf,
    pub header: HeaderSummary,
    pub slots: Vec<SlotRow>,
    pub unlocked: Option<BodySummary>,
}

impl VolumeView {
    /// 读明文头建一个"未解锁"视图。
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let (header, slots) = read_header(&path)?;
        Ok(Self {
            path,
            header,
            slots,
            unlocked: None,
        })
    }

    /// 吃下 `qzsfs info --porcelain` 的 `key=value`，填体摘要。
    ///
    /// H4 之后这个函数是**唯一**填 `unlocked` 的入口：GUI 自己不派生密钥，
    /// 也就没有"顺手校验一下"的能力：对不对由 CLI 说了算。
    pub fn apply_info(&mut self, porcelain: &str) -> Result<(), String> {
        let m = parse_kv(porcelain)?;
        self.unlocked = Some(BodySummary {
            label: m.get("label").cloned().unwrap_or_default(),
            inodes: need_u64(&m, "inodes")?,
            used_blocks: need_u64(&m, "used_blocks")?,
            free_blocks: need_u64(&m, "free_blocks")?,
            free_bytes: need_u64(&m, "free_bytes")?,
            journal_pending: m.get("journal").is_some_and(|v| v == "pending"),
            write_ops: need_u64(&m, "write_ops")?,
        });
        Ok(())
    }

    /// 回到"只知道明文头"的状态。口令字节不在这里，所以没什么要擦的。
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    /// 界面上的状态字。
    #[must_use]
    pub fn status_text(&self) -> &'static str {
        match &self.unlocked {
            None => "未解锁",
            Some(b) if b.journal_pending => "已解锁（journal 未清空）",
            Some(_) => "已解锁",
        }
    }
}

/// 两条路径是不是同一个文件。
///
/// 界面上的卷路径是用户输入的原文（可能是相对路径、可能是 `D:/x`），会话文件里记的
/// 却是后端拿到的那一份。两边直接比字符串会让"明明挂着"的卷显示"未解锁"，所以先原样
/// 比一次，再各自规范化一次；规范化失败（文件已不在）就当不是同一个：宁可这样，也
/// 不要把两个不同的卷认成一个。
#[must_use]
pub fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// 去掉路径两端的空白和成对双引号（资源管理器“复制文件地址”会给路径套一层引号）。
#[must_use]
pub fn strip_path_quotes(text: &str) -> &str {
    let s = text.trim();
    s.strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(s)
}

/// `key=value` 逐行解析。CLI 的 `--porcelain` 就是这份契约的写方。
pub fn parse_kv(text: &str) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut m = std::collections::BTreeMap::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {} is not key=value: {line:?}", i + 1));
        };
        m.insert(k.to_string(), v.to_string());
    }
    Ok(m)
}

fn need_u64(m: &std::collections::BTreeMap<String, String>, key: &str) -> Result<u64, String> {
    let raw = m
        .get(key)
        .ok_or_else(|| format!("missing {key} in the output"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("{key} is not an integer: {raw:?}"))
}

/// 吃下 `qzsfs fsck --porcelain`。退出码只区分"干净/有问题"，明细在这里。
pub fn parse_fsck(porcelain: &str) -> Result<FsckView, String> {
    let m = parse_kv(porcelain)?;
    Ok(FsckView {
        clean: need_u64(&m, "clean")? == 1,
        issues: usize::try_from(need_u64(&m, "issues")?).unwrap_or(usize::MAX),
        inodes: need_u64(&m, "inodes")?,
        dirs: need_u64(&m, "dirs")?,
        files: need_u64(&m, "files")?,
        data_blocks: need_u64(&m, "data_blocks")?,
    })
}

/// 读明文头 + 槽表。A 坏就退到 B：和 `Volume::open` 的顺序一致。
fn read_header(path: &Path) -> Result<(HeaderSummary, Vec<SlotRow>), String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut first = [0u8; BLOCK_SIZE as usize];
    f.read_exact(&mut first)
        .map_err(|e| format!("cannot read block 0: {e}"))?;
    let mut second = [0u8; BLOCK_SIZE as usize];
    f.seek(SeekFrom::Start(BLOCK_SIZE))
        .map_err(|e| format!("cannot seek to block 1: {e}"))?;
    f.read_exact(&mut second)
        .map_err(|e| format!("cannot read block 1: {e}"))?;

    for raw in [&first, &second] {
        if let Ok(h) = PlainHeader::parse(raw)
            && h.validate().is_ok()
        {
            let summary = summarize(&h)?;
            let slots = slots_of(&h);
            return Ok((summary, slots));
        }
    }
    Err("neither superblock has a valid plaintext header; this is not a QZSFS volume".to_string())
}

fn summarize(h: &PlainHeader<'_>) -> Result<HeaderSummary, String> {
    let total_blocks = h.total_blocks();
    let nominal_bytes = Layout::from_total_blocks(total_blocks)
        .map_err(|_| "total_blocks does not map to a layout".to_string())?
        .nominal_bytes();
    Ok(HeaderSummary {
        format_ver: h.format_ver(),
        total_blocks,
        nominal_bytes,
        uuid_hex: h.image_uuid().iter().map(|b| format!("{b:02x}")).collect(),
        slots_used: (0..KEY_SLOTS)
            .filter(|i| h.slot(*i).is_some_and(|s| s.iter().any(|b| *b != 0)))
            .count(),
        seq: h.sb_seq(),
    })
}

fn slots_of(h: &PlainHeader<'_>) -> Vec<SlotRow> {
    let mut rows = Vec::new();
    for i in 0..KEY_SLOTS {
        let Some(slot) = h.slot(i) else { continue };
        if slot.iter().all(|b| *b == 0) {
            continue;
        }
        let Ok(arr) = <&[u8; qzsfs_crypto::SLOT_LEN]>::try_from(slot) else {
            rows.push(SlotRow {
                index: i,
                kind: "bad length".to_string(),
                params: format!("{} B", slot.len()),
            });
            continue;
        };
        let (kind, params) = match slot_params(arr) {
            Ok(p) if p == SlotParams::V1 => (
                "passphrase slot".to_string(),
                format!(
                    "v1: {} MiB / {} passes / {} lanes",
                    p.m_cost / 1024,
                    p.t_cost,
                    p.p_cost
                ),
            ),
            Ok(p) => (
                "passphrase slot".to_string(),
                format!(
                    "custom: {} MiB / {} passes / {} lanes",
                    p.m_cost / 1024,
                    p.t_cost,
                    p.p_cost
                ),
            ),
            Err(_) => ("unknown".to_string(), "invalid type/kdf_id".to_string()),
        };
        rows.push(SlotRow {
            index: i,
            kind,
            params,
        });
    }
    rows
}

/// 建卷表单。三个输入框，默认值照 UI §7 G1：8 GiB。
#[derive(Debug, Clone)]
pub struct CreateForm {
    pub path: String,
    pub size: String,
    pub label: String,
}

impl Default for CreateForm {
    fn default() -> Self {
        Self {
            path: String::new(),
            size: "8G".to_string(),
            label: "QZSFS".to_string(),
        }
    }
}

/// 校验通过之后的建卷计划。**校验全部由 core 完成**，这里只做字段搬运。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePlan {
    pub path: PathBuf,
    pub size_text: String,
    pub label: String,
    pub blocks: u64,
    pub nominal_bytes: u64,
}

impl CreateForm {
    /// 校验 → 计划，或者一句能直接显示在输入框下面的错误。
    pub fn plan(&self) -> Result<CreatePlan, String> {
        let path_text = strip_path_quotes(&self.path);
        if path_text.is_empty() {
            return Err(if cfg!(windows) {
                r"give an image path first (e.g. D:\vault.bin)".to_string()
            } else {
                "give an image path first (e.g. /home/me/qzsfs.bin)".to_string()
            });
        }
        let size_text = self.size.trim().to_string();
        let bytes =
            qzsfs_format::parse_size(&size_text).map_err(|e| format!("nominal size: {e}"))?;
        let layout = Layout::from_size_bytes(bytes).map_err(|e| format!("nominal size: {e}"))?;
        let label = self.label.trim().to_string();
        if label.len() > 64 {
            return Err(format!("the label is {} B; the limit is 64 B", label.len()));
        }
        if Path::new(path_text).exists() {
            return Err(format!(
                "{path_text} already exists; pick another name or delete it first"
            ));
        }
        Ok(CreatePlan {
            path: PathBuf::from(path_text),
            size_text,
            label,
            blocks: layout.total_blocks,
            nominal_bytes: layout.nominal_bytes(),
        })
    }
}

impl CreatePlan {
    /// 这个计划对应的 GUI 动作（自带等价 CLI 命令）。
    #[must_use]
    pub fn action(&self) -> Action {
        Action::Create {
            path: self.path.clone(),
            size: self.size_text.clone(),
            label: self.label.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub struct App {
    pub volumes: Vec<VolumeView>,
    pub create: CreateForm,
    /// 操作日志（最近在上）。每条都带等价的 CLI 命令，方便照着复现。
    pub log: Vec<String>,
    /// 顶部的提示：`(成功, 文案)`。
    pub notice: Option<(bool, String)>,
}

impl App {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn note(&mut self, ok: bool, msg: impl Into<String>) {
        self.notice = Some((ok, msg.into()));
    }

    /// 把一个卷加入列表（只读明文头）。
    ///
    /// 同一个镜像重复打开只会选中原来那一行：两份 `VolumeView` 会各自记一份
    /// "解锁没解锁"，解锁一条、另一条永远写着"未解锁"，而挂载态两条都显示"mounted"。
    pub fn add_volume(&mut self, path: impl Into<PathBuf>) -> Result<usize, String> {
        let view = VolumeView::open(path)?;
        if let Some(idx) = self
            .volumes
            .iter()
            .position(|v| same_path(&v.path, &view.path))
        {
            self.note(true, "this volume is already in the list");
            return Ok(idx);
        }
        let idx = self.volumes.len();
        let line = format!("open {}", view.path.display());
        self.log.push(line);
        self.volumes.push(view);
        self.note(true, "added to the list (locked)");
        Ok(idx)
    }

    /// 建卷成功后把结果收进列表（建卷本身在 `qzsfs create` 里做，口令由 helper 输）。
    pub fn apply_created(&mut self, cli: &str, view: VolumeView) {
        self.log.push(format!("volume created: {cli}"));
        self.volumes.push(view);
        self.note(true, format!("volume created {cli}"));
    }

    /// 解锁成功后接管新视图（`unlocked` 已由 porcelain 填好）。
    pub fn apply_unlocked(&mut self, idx: usize, view: VolumeView) {
        self.log.push(format!("unlock {}", view.path.display()));
        if let Some(slot) = self.volumes.get_mut(idx) {
            *slot = view;
        }
        self.note(true, "unlocked (read-only view, not mounted)");
    }

    /// 体检结论。
    pub fn apply_fsck(&mut self, idx: usize, r: FsckView) {
        let path = self
            .volumes
            .get(idx)
            .map(|v| v.path.display().to_string())
            .unwrap_or_default();
        self.log.push(format!(
            "fsck {}：{}",
            path,
            if r.clean {
                "clean".to_string()
            } else {
                format!("{} issues", r.issues)
            }
        ));
        self.note(
            r.clean,
            if r.clean {
                "health check passed".to_string()
            } else {
                "health check found problems".to_string()
            },
        );
    }
}

/// 后台作业的结果。GUI 只认这几种收尾动作。
#[derive(Debug)]
pub enum JobOutcome {
    Unlocked(usize, Result<VolumeView, String>),
    /// 改口令：成功时只有"没挂载"的卷才退回"未解锁"；挂着的会话还用着旧口令派生的
    /// 密钥，UI 不能说它已经锁上了（见 `ui.rs` 的 `apply_job`）。
    Passwd(usize, Result<(), String>),
    Fscked(usize, Result<FsckView, String>),
    Created {
        cli: String,
        res: Result<VolumeView, String>,
    },
    /// QZSBOX 的一条动作（生成密钥 / 导出公钥 / 封装 / 开封）。
    ///
    /// stdout / stderr 分开留：`export-pub` 的公钥在 stdout（要原样给人复制），
    /// 指纹和"已生成"这类提示在 stderr。混在一起会把指纹粘进公钥框。
    Boxed {
        what: String,
        ok: bool,
        stdout: String,
        stderr: String,
    },
    /// qzsfs-agent tree：目录树 + 当前封存策略。
    AgentLoaded(usize, Result<TreeDoc, String>),
    /// qzsfs-agent policy set：策略写回成功。
    AgentSaved(usize, Result<(), String>),
    /// qzsfs-agent audit verify：审计链校验结果。
    AgentVerified(usize, Result<String, String>),
    /// qzsfs slot-add：追加了一个恢复口令槽（旧口令 + 新口令两帧）。
    SlotAdded(usize, Result<(), String>),
}

/// 作业的字节进度。只有"按块流式"的动作（封装 / 开封）会填；
/// KDF、体检这类没有中间点的作业，这里永远是 `None`。
///
/// 用原子而不是锁：写在工作线程、读在 UI 线程，每帧读一次，锁没必要。
#[derive(Debug, Default)]
pub struct JobProgress {
    done: std::sync::atomic::AtomicU64,
    total: std::sync::atomic::AtomicU64,
}

impl JobProgress {
    pub fn set(&self, done: u64, total: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.done.store(done, Relaxed);
        self.total.store(total, Relaxed);
    }

    /// 还不知道总数（或这个作业本来就没有进度）时返回 `None`。
    #[must_use]
    pub fn snapshot(&self) -> Option<(u64, u64)> {
        use std::sync::atomic::Ordering::Relaxed;
        let total = self.total.load(Relaxed);
        (total > 0).then(|| (self.done.load(Relaxed), total))
    }
}

/// 一个跑在工作线程上的作业。
///
/// H4 之后这里等的不再是本地 KDF，而是**两个子进程**（`qzsfs` + `qzsfs-unlock`）：
/// 干活的那个阻塞在读口令帧上，输口令的那个可能要等用户半分钟，所以照样不能占 UI 线程。
///
/// 取消的语义是**放弃等待**：GUI 不再关心结果，但两个子进程还在：helper 窗口会留在
/// 屏幕上，用户关掉它，CLI 读帧拿到 EOF 后自己退出。日志里会把这话说明白。
pub struct Job {
    pub what: String,
    started: Instant,
    handle: Option<JoinHandle<JobOutcome>>,
    /// 与工作线程共享的字节进度（见 [`JobProgress`]）。
    progress: std::sync::Arc<JobProgress>,
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Job")
            .field("what", &self.what)
            .field("running", &self.handle.is_some())
            .finish()
    }
}

impl Job {
    /// 起一条后台线程干活。QZSBOX 的封装/开封可能吃几百 MB，不能在 UI 线程里做。
    pub fn spawn<F>(what: impl Into<String>, f: F) -> Self
    where
        F: FnOnce() -> JobOutcome + Send + 'static,
    {
        Self::spawn_tracked(what, move |_| f())
    }

    /// 同上，但给工作线程一个进度句柄：线程往里写，UI 每帧读。
    ///
    /// 句柄是**参数**而不是返回值：闭包要在同一句里拿到它，写成返回值就成了
    /// "闭包引用一个还没绑定的名字"。
    pub fn spawn_tracked<F>(what: impl Into<String>, f: F) -> Self
    where
        F: FnOnce(std::sync::Arc<JobProgress>) -> JobOutcome + Send + 'static,
    {
        let progress = std::sync::Arc::new(JobProgress::default());
        let handle = {
            let progress = std::sync::Arc::clone(&progress);
            std::thread::spawn(move || f(progress))
        };
        let mut job = Self::new(what, handle);
        job.progress = progress;
        job
    }

    /// 当前进度；没有中间点的作业返回 `None`。
    #[must_use]
    pub fn snapshot(&self) -> Option<(u64, u64)> {
        self.progress.snapshot()
    }

    fn new(what: impl Into<String>, handle: JoinHandle<JobOutcome>) -> Self {
        Self {
            what: what.into(),
            started: Instant::now(),
            handle: Some(handle),
            progress: std::sync::Arc::new(JobProgress::default()),
        }
    }

    /// 已经跑了多久（秒），给界面上的计时用。
    #[must_use]
    pub fn elapsed_secs(&self) -> f32 {
        self.started.elapsed().as_secs_f32()
    }

    /// 跑完就交出结果；还在跑返回 `None`。
    pub fn poll(&mut self) -> Option<Result<JobOutcome, String>> {
        if !self.handle.as_ref()?.is_finished() {
            return None;
        }
        let handle = self.handle.take()?;
        Some(
            handle
                .join()
                .map_err(|_| "worker thread panicked".to_string()),
        )
    }
}

/// 解锁：`qzsfs info --porcelain` + `qzsfs-unlock`。GUI 全程不碰口令字节。
#[must_use]
pub fn spawn_unlock(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("unlock {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec![
                "info".to_string(),
                path.display().to_string(),
                "--porcelain".to_string(),
            ];
            let res = (|| -> Result<VolumeView, String> {
                let hs = handshake::run(&tools, &args)
                    .map_err(|e| format!("cannot start the child process: {e}"))?;
                if !hs.is_ok() {
                    return Err(hs.summary());
                }
                let mut view = VolumeView::open(&path)?;
                view.apply_info(&hs.cli_stdout)?;
                Ok(view)
            })();
            JobOutcome::Unlocked(idx, res)
        }),
    )
}

/// 改口令：`qzsfs passwd`。旧口令与新口令都由 `qzsfs-unlock --frames 2` 从同一个
/// fd 写进来，GUI 依旧一个字节都不碰。
#[must_use]
pub fn spawn_passwd(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("change passphrase {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec!["passwd".to_string(), path.display().to_string()];
            let res = (|| -> Result<(), String> {
                let hs = handshake::run_passwd(&tools, &args)
                    .map_err(|e| format!("cannot start the child process: {e}"))?;
                if hs.is_ok() {
                    Ok(())
                } else {
                    Err(hs.summary())
                }
            })();
            JobOutcome::Passwd(idx, res)
        }),
    )
}

/// 追加恢复口令槽：qzsfs slot-add。旧口令与新口令（恢复口令）各占一帧。
#[must_use]
pub fn spawn_slot_add(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("add recovery passphrase {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec!["slot-add".to_string(), path.display().to_string()];
            let res = (|| -> Result<(), String> {
                let hs = handshake::run_slot_add(&tools, &args)
                    .map_err(|e| format!("cannot start the child process: {e}"))?;
                if hs.is_ok() {
                    Ok(())
                } else {
                    Err(hs.summary())
                }
            })();
            JobOutcome::SlotAdded(idx, res)
        }),
    )
}

/// 体检：`qzsfs fsck --porcelain`。退出码 6 表示"有问题但报告完整"，照样解析。
#[must_use]
pub fn spawn_fsck(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("health check {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec![
                "fsck".to_string(),
                path.display().to_string(),
                "--porcelain".to_string(),
            ];
            let res = (|| -> Result<FsckView, String> {
                let hs = handshake::run(&tools, &args)
                    .map_err(|e| format!("cannot start the child process: {e}"))?;
                if !matches!(hs.cli_code, Some(0) | Some(6)) {
                    return Err(hs.summary());
                }
                parse_fsck(&hs.cli_stdout)
            })();
            JobOutcome::Fscked(idx, res)
        }),
    )
}

/// 读目录树与当前策略：qzsfs-agent tree <image>（经口令小窗）。
#[must_use]
pub fn spawn_agent_load(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("agent tree {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec!["tree".to_string(), path.display().to_string()];
            let res = (|| -> Result<TreeDoc, String> {
                let hs = handshake::run_agent(&tools, &args)
                    .map_err(|e| format!("cannot start qzsfs-agent: {e}"))?;
                if !hs.is_ok() {
                    return Err(hs.summary());
                }
                TreeDoc::parse(&hs.cli_stdout)
            })();
            JobOutcome::AgentLoaded(idx, res)
        }),
    )
}

/// 保存策略：把编辑好的 JSON 写到临时文件，交给 qzsfs-agent policy set。
#[must_use]
pub fn spawn_agent_save(idx: usize, path: PathBuf, tools: Tools, policy: PolicyDoc) -> Job {
    let what = format!("save agent policy {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let res = (|| -> Result<(), String> {
                let json = policy.to_json()?;
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let tmp = std::env::temp_dir().join(format!(
                    "qzfile-agent-policy-{}-{stamp}.json",
                    std::process::id()
                ));
                std::fs::write(&tmp, &json)
                    .map_err(|e| format!("cannot write the temporary policy file: {e}"))?;
                let args = vec![
                    "policy".to_string(),
                    "set".to_string(),
                    path.display().to_string(),
                    "--policy-file".to_string(),
                    tmp.display().to_string(),
                ];
                let outcome = (|| -> Result<(), String> {
                    let hs = handshake::run_agent(&tools, &args)
                        .map_err(|e| format!("cannot start qzsfs-agent: {e}"))?;
                    if hs.is_ok() {
                        Ok(())
                    } else {
                        Err(hs.summary())
                    }
                })();
                let _ = std::fs::remove_file(&tmp);
                outcome
            })();
            JobOutcome::AgentSaved(idx, res)
        }),
    )
}

/// 校验审计链：qzsfs-agent audit verify <image>。
#[must_use]
pub fn spawn_agent_verify(idx: usize, path: PathBuf, tools: Tools) -> Job {
    let what = format!("verify agent audit {}", path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec![
                "audit".to_string(),
                "verify".to_string(),
                path.display().to_string(),
            ];
            let res = (|| -> Result<String, String> {
                let hs = handshake::run_agent(&tools, &args)
                    .map_err(|e| format!("cannot start qzsfs-agent: {e}"))?;
                if hs.is_ok() {
                    Ok(hs.cli_stdout.trim().to_string())
                } else {
                    Err(hs.summary())
                }
            })();
            JobOutcome::AgentVerified(idx, res)
        }),
    )
}

/// 建卷：`qzsfs create` + `qzsfs-unlock`。口令由 helper 窗口输，GUI 只递句柄。
#[must_use]
pub fn spawn_create(plan: CreatePlan, tools: Tools) -> Job {
    let cli = plan.action().cli();
    let what = format!("create volume {}", plan.path.display());
    Job::new(
        what,
        std::thread::spawn(move || {
            let args = vec![
                "create".to_string(),
                plan.path.display().to_string(),
                "--size".to_string(),
                plan.size_text.clone(),
                "--label".to_string(),
                plan.label.clone(),
            ];
            let res = (|| -> Result<VolumeView, String> {
                let hs = handshake::run(&tools, &args)
                    .map_err(|e| format!("cannot start the child process: {e}"))?;
                if !hs.is_ok() {
                    return Err(hs.summary());
                }
                VolumeView::open(&plan.path)
            })();
            JobOutcome::Created { cli, res }
        }),
    )
}

/// 一次**挂载会话**：和 [`Job`] 不同，它不是"跑完就完"，而是可能活几小时。
///
/// 生命周期：起一对子进程（`qzsfs mount` + `qzsfs-unlock`）→ 等后端把会话文件写出来
/// （`--control` 那一侧就绪）→ 连上去看它 → 用户点卸载/取消 → 后端退出、会话文件消失。
///
/// 口令依旧不过 GUI 的手：`qzsfs-unlock` 直接写给 `qzsfs mount` 的 fd 0。
pub struct MountJob {
    pub session: String,
    pub dir: PathBuf,
    pub image: PathBuf,
    pub mountpoint: PathBuf,
    pub rw: bool,
    started: Instant,
    cli: std::process::Child,
    helper: Option<std::process::Child>,
    attach: Option<Attach>,
    pub stat: Option<qzsfs_control::Stat>,
    pub progress: Option<(String, u64, u64)>,
    pub last_err: Option<String>,
    /// 上次尝试连接控制通道的时刻（节流用：别每帧都去读会话目录）。
    last_try: Option<Instant>,
    /// 后端退出码。`None` 表示还活着。
    pub exit: Option<i32>,
}

impl std::fmt::Debug for MountJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountJob")
            .field("session", &self.session)
            .field("mountpoint", &self.mountpoint)
            .field("attached", &self.attach.is_some())
            .field("exit", &self.exit)
            .finish()
    }
}

impl MountJob {
    /// 起挂载。`--control` 与 `--session-id` 由这里给，GUI 才知道该连哪个 socket。
    pub fn start(
        image: PathBuf,
        mountpoint: PathBuf,
        rw: bool,
        tools: &Tools,
    ) -> Result<Self, String> {
        // WinFsp 是前置依赖，不随包分发。缺了就在这里说，别让后端在 delay-load
        // 上死掉、GUI 只等到一句"已放弃等待"。
        #[cfg(windows)]
        qzsfs_device::winfsp::locate()?;
        let dir = qzsfs_control::session_dir();
        let session = format!("gui-{}-{}", std::process::id(), qzsfs_control::now_secs());
        let mut args = vec![
            "mount".to_string(),
            image.display().to_string(),
            mountpoint.display().to_string(),
            format!("--control={}", dir.display()),
            format!("--session-id={session}"),
        ];
        if rw {
            args.push("--rw".to_string());
        }
        let spawned = handshake::spawn(tools, &args)
            .map_err(|e| format!("cannot start the mount process: {e}"))?;
        Ok(Self {
            session,
            dir,
            image,
            mountpoint,
            rw,
            started: Instant::now(),
            cli: spawned.cli,
            helper: Some(spawned.helper),
            attach: None,
            stat: None,
            progress: None,
            last_err: None,
            last_try: None,
            exit: None,
        })
    }

    #[must_use]
    pub fn elapsed_secs(&self) -> f32 {
        self.started.elapsed().as_secs_f32()
    }

    #[must_use]
    pub fn mounted(&self) -> bool {
        self.stat.as_ref().is_some_and(|s| s.mounted)
    }

    #[must_use]
    pub fn phase(&self) -> &'static str {
        match (self.exit, self.attach.is_some(), self.mounted()) {
            (Some(_), _, _) => "finished",
            (None, false, _) => "opening",
            (None, true, true) => "mounted",
            (None, true, false) => "ready (not mounted)",
        }
    }

    /// 收一条快照/进度/错误。UI 每帧调一次；内部自己节流。
    pub fn poll(&mut self) {
        if self.attach.is_none() && self.exit.is_none() {
            let due = self
                .last_try
                .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(200));
            if due {
                self.last_try = Some(Instant::now());
                if let Some(info) = qzsfs_control::find_by_id(&self.dir, &self.session) {
                    match Attach::connect(&info) {
                        Ok(a) => {
                            let _ = a.send(qzsfs_control::Command::Stat);
                            self.attach = Some(a);
                        }
                        Err(e) => {
                            self.last_err = Some(format!("cannot reach the control channel: {e}"))
                        }
                    }
                }
            }
        }
        if let Some(a) = self.attach.as_mut() {
            for ev in a.drain() {
                match ev {
                    qzsfs_control::Event::Ready { session, .. } => {
                        self.last_err = None;
                        if session != self.session {
                            self.last_err =
                                Some(format!("attached to the wrong session: {session}"));
                        }
                    }
                    qzsfs_control::Event::Stat { stat } => self.stat = Some(stat),
                    qzsfs_control::Event::Progress { op, done, total } => {
                        self.progress = Some((op, done, total));
                    }
                    qzsfs_control::Event::Error { code, msg } => {
                        self.last_err = Some(format!("{msg}（{code}）"));
                    }
                    qzsfs_control::Event::Bye { .. } => {}
                }
            }
        }
        if self.exit.is_none()
            && let Ok(Some(status)) = self.cli.try_wait()
        {
            self.exit = Some(status.code().unwrap_or(-1));
        }
        if let Some(h) = self.helper.as_mut()
            && matches!(h.try_wait(), Ok(Some(_)))
        {
            self.helper = None;
        }
    }

    /// 请后端优雅退出（会先断内核，再清 journal）。
    pub fn request_unmount(&mut self) -> bool {
        self.attach
            .as_ref()
            .is_some_and(|a| a.send(qzsfs_control::Command::Unmount))
    }

    /// 取消：让后端放弃当前长操作并退出。
    pub fn request_cancel(&mut self) -> bool {
        self.attach.as_ref().is_some_and(|a| {
            a.send(qzsfs_control::Command::Cancel {
                reason: Some("cancelled from the GUI".to_string()),
            })
        })
    }

    /// 最后手段：控制通道没起来（KDF 中途取消）时直接结束子进程。
    pub fn kill(&mut self) {
        let _ = self.cli.kill();
        if let Some(mut h) = self.helper.take() {
            let _ = h.kill();
        }
    }
}
