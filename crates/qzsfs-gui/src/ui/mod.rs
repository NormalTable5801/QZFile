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

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui;

use qzsfs_control::{SessionInfo, Stat};
use qzsfs_gui::agent::{AgentJob, AuditLine, PolicyDoc, TreeDoc};
use qzsfs_gui::control::Attach;
use qzsfs_gui::handshake::Tools;
use qzsfs_gui::i18n::{self, Lang};
use qzsfs_gui::settings::{LangPref, Settings};
use qzsfs_gui::state::{App, FsckView, Job, MountJob};

mod jobs;
mod panels;
mod shell;
#[cfg(test)]
mod snapshot;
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
    /// 三态保险箱：当前编辑的卷、目录树、策略草稿与运行中的 AI 会话。
    agent_idx: Option<usize>,
    agent_tree: Option<TreeDoc>,
    agent_policy: Option<PolicyDoc>,
    agent_dirty: bool,
    agent_job: Option<AgentJob>,
    agent_ttl: u64,
    agent_audit: Vec<AuditLine>,
    agent_audit_at: Instant,
    agent_denied_only: bool,
    agent_writes_only: bool,
    agent_dir_filter: String,
    /// 上次 `audit verify` 的结论（属于哪个卷 + 原话）。
    agent_verified: Option<(PathBuf, String)>,
    /// 语言偏好（设置窗口里改）与它现在的落地结果。
    lang_pref: LangPref,
    lang: Lang,
    /// 设置窗口开着没有。
    settings_open: bool,
    /// 以 root 起的：挂载一律拒绝，顶栏给一句话说明。
    elevated: bool,
}

impl Gui {
    pub(crate) fn new() -> Self {
        let (settings, problem) = Settings::load();
        let lang_pref = settings.lang;
        let lang = lang_pref.resolve();
        let mut gui = Self {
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
            agent_idx: None,
            agent_tree: None,
            agent_policy: None,
            agent_dirty: false,
            agent_job: None,
            agent_ttl: 30,
            agent_audit: Vec::new(),
            agent_audit_at: Instant::now() - Duration::from_secs(5),
            agent_denied_only: false,
            agent_writes_only: false,
            agent_dir_filter: String::new(),
            agent_verified: None,
            lang_pref,
            lang,
            settings_open: false,
            elevated: util::elevated(),
        };
        if let Some(problem) = problem {
            gui.app.log.push(problem);
        }
        gui
    }

    /// 换语言：立即生效，并落盘。写不进去只记一行，不改已经生效的语言。
    pub(crate) fn set_lang(&mut self, pref: LangPref) {
        self.lang_pref = pref;
        self.lang = pref.resolve();
        let settings = Settings { lang: pref };
        if let Err(err) = settings.save() {
            self.app.log.push(format!("settings: cannot save: {err}"));
        }
    }

    /// 设置窗口：目前只有一项，语言。
    pub(crate) fn settings_window(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        let mut open = self.settings_open;
        let mut chosen = None;
        egui::Window::new(i18n::tr(lang, "设置"))
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .show(ctx, |ui| {
                ui.label(i18n::tr(lang, "语言"));
                for pref in [LangPref::System, LangPref::Zh, LangPref::En] {
                    // 语言名用它自己的写法：中文界面里写"中文"，英文界面里也写"中文"。
                    let text = match pref {
                        LangPref::System => i18n::tr(lang, "跟随系统"),
                        LangPref::Zh => "中文",
                        LangPref::En => "English",
                    };
                    if ui.radio(self.lang_pref == pref, text).clicked() && self.lang_pref != pref {
                        chosen = Some(pref);
                    }
                }
            });
        self.settings_open = open;
        if let Some(pref) = chosen {
            self.set_lang(pref);
        }
    }
}
