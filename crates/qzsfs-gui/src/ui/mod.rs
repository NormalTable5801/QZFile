// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! egui 外壳：只画状态、只发意图（UI §3.3）。
//!
//! 这一层刻意很薄：所有规则在 `state` / `qzsfs-core`，这里只做三件事：
//! 读 `App`、把点击变成 `Action`、把结果显示出来。凡是这里出现 `if 大小 < ...`
//! 之类的判断，都算实现错了（铁律 1）。
//!
//! G1 这一版做到的与**没做到**的，都写在下面，不藏：
//!
//! | 项 | 状态 |
//! |---|---|
//! | 建卷 / 看头 / 解锁 / 密钥槽 / info / 体检 | ✅ |
//! | 每个动作回显等价 CLI（铁律 3） | ✅ |
//! | 口令框中立自绘（ASCII 直通、圆点回显、Backspace） | ✅ |
//! | 日志面板 | ✅（内存，最近 200 条） |
//! | 挂载 / 卸载 | ✅ 真的起 `qzsfs mount`，控制通道盯着它（G0） |
//! | 进度与取消 | ✅ 会话就绪/已挂载/已跑秒数；取消 = 让后端收手，不是杀进程 |
//! | 会话列表 | ✅ 本机所有会话都能看、能附加、能卸载（含 CLI 起的那种） |
//! | 挂载 / 卸载（Windows） | ✅ G2b 之后与 Linux 同一条路（命名管道） |
//! | H3 禁 dump | 🟡 Linux 有 `prctl`；Windows 无等价能力（文档记为限制） |
//! | H2 防截屏（Windows） | ✅ `qzsfs-unlock` 调 `WDA_EXCLUDEFROMCAPTURE` |

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use qzsfs_control::{SessionInfo, Stat};
use qzsfs_gui::control::Attach;
use qzsfs_gui::handshake::Tools;
use qzsfs_gui::state::{App, FsckView, Job, MountJob, VolumeView, same_path};

mod jobs;
mod panels;
mod shell;
mod util;

pub(crate) use shell::run;

use util::default_mountpoint;

/// 界面本体的状态。`App` 是模型，这里只放纯 UI 的东西。
pub(crate) struct Gui {
    app: App,
    selected: Option<usize>,
    /// H4：`qzsfs` 与 `qzsfs-unlock` 的位置。GUI 只负责把它们凑到一起。
    tools: Tools,
    new_path: String,
    mountpoint: String,
    mount_rw: bool,
    /// 体检结论 + 它是哪个卷的。不记卷名就会画到"当前选中"的那个卷头上。
    last_fsck: Option<(PathBuf, FsckView)>,
    /// 正在跑的后台作业（解锁 / 体检 / 建卷）。
    job: Option<Job>,
    /// 本窗口起的挂载会话（一个窗口同时只盯一个）。
    mount: Option<MountJob>,
    /// 外部会话（CLI 起的），只读地"附加"上去看状态。
    attached: Option<Attach>,
    attached_stat: Option<Stat>,
    /// 会话目录的快照，2 s 刷一次。
    sessions: Vec<SessionInfo>,
    sessions_at: Instant,
    /// 顶栏那句提示是什么时候出现的：用来让它到点自己撤掉。
    notice_seen: Option<(String, Instant)>,
    /// QZSBOX 检视：胶囊路径 + 上次输出（只读，不需要任何密钥）。
    qzsbox_path: String,
    /// 上次检视的结论：`(读的是哪个文件, 原文)`。路径被改过就不再显示，免得
    /// 旧字段表挂在新输入框下面。
    qzsbox_out: Option<(String, String)>,
    /// QZSBOX 工作台：密钥对 / 封装 / 开封。
    box_key: String,
    box_name: String,
    /// 公钥框：`(从哪个私钥导出的, 公钥本身)`。换了私钥就不显示。
    box_pub: Option<(String, String)>,
    /// 点了「导出公钥」但那把私钥还没回来：成功后用它给 `box_pub` 配对。
    box_pub_pending: Option<String>,
    box_seal_to: String,
    box_seal_in: String,
    box_seal_out: String,
    box_open_key: String,
    box_open_in: String,
    box_open_out: String,
    /// 上一次动作的原话（成功是 stdout 摘要，失败是 stderr）。
    box_msg: Option<String>,
    /// 输出已存在时是否覆盖（对应 CLI 的 `--force`）。默认不打勾：
    /// 生成密钥把旧私钥冲掉是不可逆的，得让用户自己点。
    box_force: bool,
}

impl Gui {
    pub(crate) fn new() -> Self {
        Self {
            app: App::new(),
            selected: None,
            tools: Tools::discover(),
            new_path: String::new(),
            mountpoint: default_mountpoint(),
            mount_rw: false,
            last_fsck: None,
            job: None,
            mount: None,
            attached: None,
            attached_stat: None,
            sessions: Vec::new(),
            sessions_at: Instant::now() - Duration::from_secs(10),
            notice_seen: None,
            qzsbox_path: String::new(),
            qzsbox_out: None,
            box_key: String::new(),
            box_name: String::new(),
            box_pub: None,
            box_pub_pending: None,
            box_seal_to: String::new(),
            box_seal_in: String::new(),
            box_seal_out: String::new(),
            box_open_key: String::new(),
            box_open_in: String::new(),
            box_open_out: String::new(),
            box_msg: None,
            box_force: false,
        }
    }

    /// 换选中。顺手把只属于上一个卷的界面草稿清掉。
    ///
    /// 挂载点和"读写"是窗口里的草稿，不是卷的属性：沿用上一个卷的 `Q:`，下一次挂载
    /// 必然撞在已占用的盘符上；沿用"读写"更会把本来只想只读看的卷挂成可写。
    pub(crate) fn select(&mut self, idx: Option<usize>) {
        if self.selected == idx {
            return;
        }
        self.selected = idx;
        self.last_fsck = None;
        self.mountpoint = default_mountpoint();
        self.mount_rw = false;
    }

    /// 这个卷现在是不是挂着（本窗口起的会话、别处起的会话都算）。
    pub(crate) fn mounted_here(&self, path: &Path) -> bool {
        if self
            .mount
            .as_ref()
            .is_some_and(|m| m.exit.is_none() && m.mounted() && same_path(&m.image, path))
        {
            return true;
        }
        self.sessions
            .iter()
            .any(|s| same_path(Path::new(&s.image), path))
    }

    /// 列表与标题上的状态字：**挂着就优先说挂着**。
    ///
    /// `Volume::status_text()` 只看“本窗口有没有看过体摘要”，跟“盘符在不在”是
    /// 两件事。输了口令、`Q:` 都出来了，左边还写着“未解锁”，只会让人以为没挂上。
    /// 所以这里先看会话（本窗口起的、别处起的都算），再退回解锁状态。
    /// 判据按规范化后的路径比：用户可能用相对路径打开，会话里记的是另一份写法。
    pub(crate) fn volume_state(&self, v: &VolumeView) -> &'static str {
        if self.mounted_here(&v.path) {
            // 本窗口正盯着的那个才叫"已挂载"；别处的会话（包括本窗口丢掉记录的那个）
            // 说清楚是谁在管，免得让人以为可以在本窗口卸载。
            let mine = self
                .mount
                .as_ref()
                .is_some_and(|m| m.exit.is_none() && m.mounted() && same_path(&m.image, &v.path));
            return if mine {
                "已挂载"
            } else {
                "已挂载（外部会话）"
            };
        }
        v.status_text()
    }
}
