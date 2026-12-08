//! egui 外壳：只画状态、只发意图（UI §3.3）。
//!
//! 这一层刻意很薄：所有规则在 `state` / `qzsfs-core`，这里只做三件事——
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
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Key, Layout as ELayout, RichText};

use qzsfs_control::{Command, SessionInfo, Stat, list_sessions};
use qzsfs_gui::actions::Action;
use qzsfs_gui::control::Attach;
use qzsfs_gui::handshake::Tools;
use qzsfs_gui::state::{
    App, FsckView, Job, JobOutcome, MountJob, VolumeView, spawn_create, spawn_fsck, spawn_passwd,
    spawn_unlock,
};

/// 启动窗口。`initial` 是可选的第一条路径（命令行参数或桌面"打开方式"）。
pub(crate) fn run(initial: Option<String>) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([880.0, 560.0])
            .with_title("QZSFS 管理台"),
        ..Default::default()
    };
    eframe::run_native(
        "QZSFS 管理台",
        options,
        Box::new(move |cc| {
            install_cjk_font(&cc.egui_ctx);
            let mut gui = Gui::new();
            if let Some(path) = initial.as_ref() {
                match gui.app.add_volume(PathBuf::from(path)) {
                    Ok(idx) => gui.selected = Some(idx),
                    Err(e) => gui.app.notice = Some((false, e)),
                }
            }
            Ok(Box::new(gui))
        }),
    )
}

/// 不内嵌字体（省 ~20 MB）：运行时从系统取一份 CJK，缺了就退回 ASCII 并提示。
fn install_cjk_font(ctx: &egui::Context) {
    const CANDIDATES: &[&str] = &[
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/simhei.ttf",
    ];
    for path in CANDIDATES {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        let mut fonts = egui::FontDefinitions::default();
        fonts.font_data.insert(
            "cjk".to_owned(),
            Arc::new(egui::FontData::from_owned(bytes)),
        );
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, "cjk".to_owned());
        }
        ctx.set_fonts(fonts);
        return;
    }
    // 找不到就继续跑：ASCII 还看得见，只是中文会变方框。不静默——日志里会留痕。
}

/// 界面本体的状态。`App` 是模型，这里只放纯 UI 的东西。
/// 默认挂载点：只在界面上做默认值，最终仍由 `qzsfs mount` 判。
///
/// Windows 上没有 `/mnt`，默认值若照抄 Linux 就是"点一下必然失败"。
/// 所以那边挑第一个没被占用的盘符（Q: 起往后找），找不到就留空让用户填。
#[cfg(windows)]
fn default_mountpoint() -> String {
    for letter in b'Q'..=b'Z' {
        let drive = format!("{}:", letter as char);
        if !std::path::Path::new(&format!("{drive}\\")).exists() {
            return drive;
        }
    }
    String::new()
}

#[cfg(not(windows))]
fn default_mountpoint() -> String {
    "/mnt/qzsfs".to_string()
}

/// 输入框的路径提示按平台给：Linux 写 `/path/to/x`，Windows 写 `D:\x`。
#[must_use]
fn p_hint(unix: &'static str, win: &'static str) -> &'static str {
    if cfg!(windows) { win } else { unix }
}

struct Gui {
    app: App,
    selected: Option<usize>,
    /// H4：`qzsfs` 与 `qzsfs-unlock` 的位置。GUI 只负责把它们凑到一起。
    tools: Tools,
    new_path: String,
    mountpoint: String,
    mount_rw: bool,
    last_fsck: Option<FsckView>,
    last_cli: String,
    /// 正在跑的后台作业（解锁 / 体检 / 建卷）。
    job: Option<Job>,
    /// 本窗口起的挂载会话。
    mount: Option<MountJob>,
    /// 外部会话（CLI 起的）——只读地"附加"上去看状态。
    attached: Option<Attach>,
    attached_stat: Option<Stat>,
    /// 会话目录的快照，2 s 刷一次。
    sessions: Vec<SessionInfo>,
    sessions_at: Instant,
    /// QZSBOX 检视：胶囊路径 + 上次输出（只读，不需要任何密钥）。
    qzsbox_path: String,
    qzsbox_out: Option<String>,
    /// QZSBOX 工作台：密钥对 / 封装 / 开封。
    box_key: String,
    box_name: String,
    box_pub: Option<String>,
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
    fn new() -> Self {
        Self {
            app: App::new(),
            selected: None,
            tools: Tools::discover(),
            new_path: String::new(),
            mountpoint: default_mountpoint(),
            mount_rw: false,
            last_fsck: None,
            last_cli: String::new(),
            job: None,
            mount: None,
            attached: None,
            attached_stat: None,
            sessions: Vec::new(),
            sessions_at: Instant::now() - Duration::from_secs(10),
            qzsbox_path: String::new(),
            qzsbox_out: None,
            box_key: String::new(),
            box_name: String::new(),
            box_pub: None,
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

    /// 收尾：把作业结果落到状态上。判据都在 `App::apply_*` 里，这里只做搬运。
    fn apply_job(&mut self, done: Result<JobOutcome, String>) {
        match done {
            Err(e) => self.app.notice = Some((false, e)),
            Ok(JobOutcome::Opened(res)) => match res {
                Ok(view) => {
                    self.app.log.push(format!("打开 {}", view.path.display()));
                    let idx = self.app.volumes.len();
                    self.app.volumes.push(view);
                    self.selected = Some(idx);
                    self.app.notice = Some((true, "已加入列表（未解锁）".to_string()));
                }
                Err(e) => self.app.notice = Some((false, e)),
            },
            Ok(JobOutcome::Unlocked(idx, res)) => match res {
                Ok(view) => {
                    self.app.apply_unlocked(idx, view);
                    self.last_fsck = None;
                }
                Err(e) => self.app.notice = Some((false, e)),
            },
            Ok(JobOutcome::Passwd(idx, res)) => match res {
                Ok(()) => {
                    if let Some(v) = self.app.volumes.get_mut(idx) {
                        // 旧口令已经失效，内存里的"已解锁"视图不能继续冒充。
                        v.lock();
                    }
                    self.app.log.push(format!("改口令：{}", idx + 1));
                    self.app.notice =
                        Some((true, "口令已改；旧口令不再可用，请重新解锁".to_string()));
                }
                Err(e) => self.app.notice = Some((false, e)),
            },
            Ok(JobOutcome::Fscked(idx, res)) => match res {
                Ok(r) => {
                    self.app.apply_fsck(idx, r.clone());
                    self.last_fsck = Some(r);
                }
                Err(e) => self.app.notice = Some((false, e)),
            },
            Ok(JobOutcome::Created { cli, res }) => match res {
                Ok(view) => {
                    self.app.apply_created(&cli, view);
                    let idx = self.app.volumes.len().saturating_sub(1);
                    self.selected = Some(idx);
                    self.last_fsck = None;
                }
                Err(e) => self.app.notice = Some((false, e)),
            },
            Ok(JobOutcome::Boxed {
                what,
                ok,
                stdout,
                stderr,
            }) => {
                self.app.log.push(format!("qzsbox {what}"));
                if ok && what == "导出公钥" {
                    self.box_pub = Some(stdout.trim().to_string());
                    let hint = stderr.trim();
                    self.box_msg = (!hint.is_empty()).then(|| hint.to_string());
                    self.app.notice = Some((true, "公钥已导出（见下方公钥框）".to_string()));
                } else {
                    let text = if ok {
                        let mut both = stdout.trim().to_string();
                        let err = stderr.trim();
                        if !err.is_empty() {
                            both.push('\n');
                            both.push_str(err);
                        }
                        both
                    } else {
                        let err = stderr.trim();
                        if err.is_empty() {
                            stdout.trim().to_string()
                        } else {
                            err.to_string()
                        }
                    };
                    self.box_msg = Some(text);
                    self.app.notice = Some((
                        ok,
                        if ok {
                            format!("qzsbox {what} 完成")
                        } else {
                            format!("qzsbox {what} 失败")
                        },
                    ));
                }
            }
        }
    }
}

impl eframe::App for Gui {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        use egui::containers::{CentralPanel, Panel};

        // 拖进来的文件先归位（见 `accept_dropped`），再画界面：
        // 同一帧就能看见输入框里已经有了路径。
        self.accept_dropped(root.ctx());

        // 每帧先收后台作业的结果，再画界面：跑完的那一帧就已经是新状态。
        if let Some(done) = self.job.as_mut().and_then(Job::poll) {
            self.job = None;
            self.apply_job(done);
        }
        // 挂载会话：每帧问一次（Attach 内部 500 ms 一次 Ping，UI 这边只搬结果）。
        let mut live = false;
        if let Some(m) = self.mount.as_mut() {
            m.poll();
            live = m.exit.is_none();
        }
        // 正常收尾（卸载成功 / 卷摘干净后退出码 0）就不该留记录：面板要回到
        // "可以再挂一次"的样子，而不是停在"后端已退出（0）"等用户手点清理。
        // 非 0 的**留着**——那种是"为什么退了"，得让人看见。
        let finished = self.mount.as_ref().and_then(|m| {
            (m.exit == Some(0)).then(|| (m.session.clone(), m.mountpoint.display().to_string()))
        });
        if let Some((session, mnt)) = finished {
            self.mount = None;
            self.app
                .log
                .push(format!("会话 {session} 已收尾，{mnt} 已摘下"));
        }
        if let Some(a) = self.attached.as_mut() {
            for ev in a.drain() {
                if let qzsfs_control::Event::Stat { stat } = ev {
                    self.attached_stat = Some(stat);
                }
            }
            // 对端 bye（或被别人结束）之后，卡片不该留着一个已经不在的会话。
            if a.closed() {
                let name = self
                    .attached_stat
                    .as_ref()
                    .map_or_else(|| "会话".to_string(), |s| s.session.clone());
                self.attached = None;
                self.attached_stat = None;
                self.sessions_at = Instant::now() - Duration::from_secs(10);
                self.app.log.push(format!("会话 {name} 已结束"));
            } else {
                live = true;
            }
        }
        // 会话目录 2 s 扫一次：CLI 起的会话也要出现在列表里。
        if self.sessions_at.elapsed() >= Duration::from_secs(2) {
            self.sessions = list_sessions(&qzsfs_control::session_dir());
            self.sessions_at = Instant::now();
        }
        let busy = self.job.is_some();
        // 会话列表 2 s 刷一次：界面静止时也得让这条定时醒来，否则外部会话退出后
        // 左栏会一直挂着一条点不动的死条目。
        root.ctx().request_repaint_after(Duration::from_secs(2));
        if busy || live {
            // 作业在跑：让计时器每帧刷新，否则窗口静止时数字不动。
            root.ctx().request_repaint();
        }

        Panel::top("top").show(root, |ui| {
            ui.horizontal(|ui| {
                ui.heading("QZSFS 管理台");
                ui.separator();
                ui.label(
                    RichText::new("G1：建卷 / 看头 / 解锁 / 体检 / 挂载（控制通道 v1）").weak(),
                );
                ui.with_layout(ELayout::right_to_left(Align::Center), |ui| {
                    if !self.tools.complete() {
                        // 装错了就说清楚：缺哪个二进制、它去哪儿找过（同目录 → PATH）。
                        ui.label(
                            RichText::new(format!(
                                "缺 {} 或 {}：带口令的动作会被禁用",
                                self.tools.cli.display(),
                                self.tools.helper.display()
                            ))
                            .color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
                        );
                    }
                    let mut cancel = false;
                    if let Some(job) = &self.job {
                        if ui
                            .button("取消等待")
                            .on_hover_text("KDF 没有中断点：这只表示不再等它，线程会跑完并丢弃结果")
                            .clicked()
                        {
                            cancel = true;
                        }
                        ui.add(egui::Spinner::new());
                        ui.label(
                            RichText::new(format!("{}… {:.1} s", job.what, job.elapsed_secs()))
                                .color(Color32::from_rgb(0x4a, 0x90, 0xd9)),
                        );
                        // 只有分块的动作才有字节进度；KDF 这类没有中间点的作业
                        // 就停在"跑了多久"，不画一根永远不动的空条。
                        if let Some((done, total)) = job.snapshot() {
                            ui.add(
                                egui::ProgressBar::new(done as f32 / total as f32)
                                    .desired_width(220.0)
                                    .text(format!("{} / {}", human(done), human(total))),
                            );
                        }
                    }
                    if cancel && let Some(job) = self.job.take() {
                        self.app.log.push(format!(
                            "放弃等待：{}（KDF 不可中断，线程跑完即丢弃）",
                            job.what
                        ));
                        self.app.notice = Some((false, "已放弃等待，后台仍在算".to_string()));
                    }
                    if let Some((ok, msg)) = &self.app.notice {
                        let color = if *ok {
                            Color32::from_rgb(0x3d, 0x9a, 0x5f)
                        } else {
                            Color32::from_rgb(0xc0, 0x39, 0x2b)
                        };
                        ui.label(RichText::new(msg).color(color));
                    }
                });
            });
        });

        Panel::left("vols")
            .resizable(true)
            .default_size(280.0)
            .show(root, |ui| {
                ui.add_space(4.0);
                ui.label(RichText::new("卷").strong());
                ui.add_space(4.0);

                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_path)
                            .hint_text(p_hint("/path/to/qzsfs.bin", "D:\\vault.bin"))
                            .desired_width(170.0),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    if ui.button("打开").clicked() || enter {
                        let p = PathBuf::from(self.new_path.trim());
                        if p.as_os_str().is_empty() {
                            self.app.notice = Some((false, "先给镜像路径".to_string()));
                        } else {
                            match self.app.add_volume(p) {
                                Ok(idx) => {
                                    self.selected = Some(idx);
                                    self.new_path.clear();
                                }
                                Err(e) => self.app.notice = Some((false, e)),
                            }
                        }
                    }
                });

                ui.separator();
                let mut pick: Option<usize> = None;
                for (i, v) in self.app.volumes.iter().enumerate() {
                    let name = v.path.file_name().map_or_else(
                        || v.path.display().to_string(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                    let label = format!(
                        "{name}  ·  {}\n{}",
                        self.volume_state(v),
                        human(v.header.nominal_bytes)
                    );
                    if ui
                        .selectable_label(self.selected == Some(i), label)
                        .clicked()
                    {
                        pick = Some(i);
                    }
                }
                if let Some(i) = pick {
                    self.selected = Some(i);
                    self.last_fsck = None;
                }
                if self.app.volumes.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("还没有卷。右边可以先建一个。").weak());
                }

                ui.add_space(10.0);
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("挂载会话").strong());
                    ui.label(
                        RichText::new(format!("{} 个", self.sessions.len()))
                            .weak()
                            .small(),
                    );
                });
                if self.sessions.is_empty() {
                    ui.label(RichText::new("没有正在跑的挂载会话").weak().small());
                }
                let mut attach: Option<SessionInfo> = None;
                for s in &self.sessions {
                    let mine = self.mount.as_ref().is_some_and(|m| m.session == s.session);
                    let label = format!(
                        "{}  ·  {}\n{}",
                        s.session,
                        if mine { "本窗口" } else { "外部" },
                        s.mountpoint
                    );
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(label).small());
                        if !mine && ui.small_button("附加").clicked() {
                            attach = Some(s.clone());
                        }
                    });
                }
                if let Some(s) = attach {
                    match Attach::connect(&s) {
                        Ok(a) => {
                            let _ = a.send(Command::Ping);
                            self.app.log.push(format!("附加会话 {}", s.session));
                            self.attached = Some(a);
                            self.attached_stat = None;
                        }
                        Err(e) => self.app.notice = Some((false, format!("附加失败：{e}"))),
                    }
                }
            });

        Panel::bottom("log")
            .resizable(true)
            .default_size(140.0)
            .size_range(90.0..=320.0)
            .show(root, |ui| {
                ui.set_min_height(110.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("日志").strong());
                    if ui.small_button("清空").clicked() {
                        self.app.log.clear();
                    }
                });
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in self.app.log.iter().rev().take(200) {
                            ui.monospace(line);
                        }
                    });
            });

        CentralPanel::default().show(root, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    self.attached_card(ui);
                    // 新建卷默认折起来：它是低频动作，展开会挤掉下面的挂载/检视。
                    egui::CollapsingHeader::new(RichText::new("新建卷").strong())
                        .id_salt("create-fold")
                        .default_open(false)
                        .show(ui, |ui| self.create_panel(ui));
                    ui.add_space(8.0);
                    ui.separator();
                    self.detail_panel(ui);
                    ui.add_space(12.0);
                    ui.separator();
                    self.qzsbox_panel(ui);
                });
        });
    }
}

impl Gui {
    /// 建卷面板：三个输入，校验全部由 core 返回。
    fn create_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(
            RichText::new("默认 8 GiB，64 MiB–16 TiB，4 KiB 对齐；上限与对齐由 qzsfs-core 判")
                .weak(),
        );

        egui::Grid::new("create-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("镜像路径");
                ui.add(
                    egui::TextEdit::singleline(&mut self.app.create.path)
                        .hint_text(p_hint("/home/me/qzsfs.bin", "D:\\vault.bin"))
                        .desired_width(420.0),
                );
                ui.end_row();

                ui.label("标称容量");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.app.create.size).desired_width(120.0),
                    );
                    ui.label(RichText::new("例：8G / 512M / 65536K").weak());
                });
                ui.end_row();

                ui.label("卷标");
                ui.add(egui::TextEdit::singleline(&mut self.app.create.label).desired_width(240.0));
                ui.end_row();
            });

        let plan = self.app.create.plan();
        if let Err(e) = &plan {
            ui.label(RichText::new(format!("✗ {e}")).color(Color32::from_rgb(0xc0, 0x39, 0x2b)));
        } else if let Ok(p) = &plan {
            ui.label(
                RichText::new(format!(
                    "→ {} 块 / 标称 {}；等价命令：{}",
                    p.blocks,
                    human(p.nominal_bytes),
                    p.action().cli()
                ))
                .weak()
                .monospace(),
            );
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let busy = self.job.is_some();
            let ready = plan.is_ok() && !busy && self.tools.complete();
            if ui.add_enabled(ready, egui::Button::new("建卷")).clicked()
                && let Ok(p) = &plan
            {
                self.job = Some(spawn_create(p.clone(), self.tools.clone()));
            }
            ui.label(
                RichText::new("口令在弹出的小窗口里输：qzsfs-unlock 写进管道，GUI 只递句柄").weak(),
            );
        });
    }

    /// 列表与标题上的状态字：**挂着就优先说挂着**。
    ///
    /// `Volume::status_text()` 只看“本窗口有没有看过体摘要”，跟“盘符在不在”是
    /// 两件事。输了口令、`Q:` 都出来了，左边还写着“未解锁”，只会让人以为没挂上。
    /// 所以这里先看会话（本窗口起的、别处起的都算），再退回解锁状态。
    fn volume_state(&self, v: &VolumeView) -> &'static str {
        if self
            .mount
            .as_ref()
            .is_some_and(|m| m.image == v.path && m.exit.is_none() && m.mounted())
        {
            return "已挂载";
        }
        if self
            .sessions
            .iter()
            .any(|s| std::path::Path::new(&s.image) == v.path.as_path())
        {
            return "已挂载（外部会话）";
        }
        v.status_text()
    }

    /// 选中卷的详情。
    fn detail_panel(&mut self, ui: &mut egui::Ui) {
        let Some(idx) = self.selected else {
            ui.add_space(12.0);
            ui.label(RichText::new("左边选一个卷，或先建一个。").weak());
            return;
        };
        let Some(v) = self.app.volumes.get(idx).cloned() else {
            self.selected = None;
            return;
        };

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(v.path.display().to_string()).strong());
            ui.label(RichText::new(format!("· {}", self.volume_state(&v))).weak());
        });

        egui::Grid::new("header-grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label("格式版本");
                ui.monospace(v.header.format_ver.to_string());
                ui.end_row();
                ui.label("标称容量");
                ui.monospace(format!(
                    "{}（{} 块 × 4 KiB）",
                    human(v.header.nominal_bytes),
                    v.header.total_blocks
                ));
                ui.end_row();
                ui.label("image_uuid");
                ui.monospace(&v.header.uuid_hex);
                ui.end_row();
                ui.label("超级块 seq");
                ui.monospace(v.header.seq.to_string());
                ui.end_row();
                ui.label("密钥槽");
                ui.monospace(format!("已用 {} / 8", v.header.slots_used));
                ui.end_row();
            });

        if !v.slots.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("密钥槽").strong());
            egui::Grid::new("slot-grid")
                .num_columns(3)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("#").weak());
                    ui.label(RichText::new("类型").weak());
                    ui.label(RichText::new("KDF 参数").weak());
                    ui.end_row();
                    for s in &v.slots {
                        ui.monospace(s.index.to_string());
                        ui.label(&s.kind);
                        ui.label(&s.params);
                        ui.end_row();
                    }
                });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let idle = self.job.is_none() && self.tools.complete();
            // 已解锁就没有"再解锁"这一说：要重来先"锁定"。
            if v.unlocked.is_none()
                && ui
                    .add_enabled(idle, egui::Button::new("解锁"))
                    .on_hover_text("弹出 qzsfs-unlock 小窗口输口令；GUI 不接触口令字节")
                    .clicked()
            {
                self.job = Some(spawn_unlock(idx, v.path.clone(), self.tools.clone()));
            }
            if v.unlocked.is_some() {
                if ui.button("锁定").clicked() {
                    if let Some(x) = self.app.volumes.get_mut(idx) {
                        x.lock();
                    }
                    self.last_fsck = None;
                }
                // 体检是另一次开卷：口令一次性、不缓存，所以还得在 helper 里再输一遍。
                if ui
                    .add_enabled(idle, egui::Button::new("体检"))
                    .on_hover_text("再弹一次 qzsfs-unlock；口令不缓存在 GUI 里")
                    .clicked()
                {
                    self.job = Some(spawn_fsck(idx, v.path.clone(), self.tools.clone()));
                }
                // 改口令要两段（旧 + 新）：同一个小窗、两个框、同一个 fd 写两帧。
                if ui
                    .add_enabled(idle, egui::Button::new("改口令"))
                    .on_hover_text("弹 qzsfs-unlock 输旧口令与新口令；GUI 不接触任何一段")
                    .clicked()
                {
                    self.job = Some(spawn_passwd(idx, v.path.clone(), self.tools.clone()));
                }
            } else {
                ui.label(RichText::new("先解锁才能体检/挂载").weak());
            }
        });

        if let Some(body) = &v.unlocked {
            ui.add_space(6.0);
            egui::Grid::new("body-grid")
                .num_columns(2)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label("卷标");
                    ui.monospace(&body.label);
                    ui.end_row();
                    ui.label("inode 数");
                    ui.monospace(body.inodes.to_string());
                    ui.end_row();
                    ui.label("已用 / 空闲");
                    ui.monospace(format!(
                        "{} / {} 块（可用 {}）",
                        body.used_blocks,
                        body.free_blocks,
                        human(body.free_bytes)
                    ));
                    ui.end_row();
                    ui.label("journal");
                    ui.monospace(if body.journal_pending {
                        "未清空（先 recover）"
                    } else {
                        "干净"
                    });
                    ui.end_row();
                    ui.label("write_ops");
                    ui.monospace(format!("{} / 2^32", body.write_ops));
                    ui.end_row();
                });
        }

        if let Some(r) = &self.last_fsck {
            ui.add_space(6.0);
            let (mark, color) = if r.clean {
                ("✓ 干净", Color32::from_rgb(0x3d, 0x9a, 0x5f))
            } else {
                ("✗ 有问题", Color32::from_rgb(0xc0, 0x39, 0x2b))
            };
            ui.label(RichText::new(mark).color(color));
            ui.monospace(format!(
                "inode {} / 目录 {} / 文件 {} / 数据块 {} / 问题 {}",
                r.inodes, r.dirs, r.files, r.data_blocks, r.issues
            ));
        }

        ui.add_space(10.0);
        ui.separator();
        ui.label(RichText::new("挂载").strong());
        self.mount_panel(ui, v.path.clone(), v.unlocked.is_some());
    }

    /// 附加在**别的**会话上时（CLI 起的后端），把它的实况固定画在中央顶部。
    ///
    /// 为什么不做进某个卷的面板：附加是"看一个正在跑的进程"，跟当前选没选卷无关。
    fn attached_card(&mut self, ui: &mut egui::Ui) {
        let Some(st) = self.attached_stat.clone() else {
            return;
        };
        ui.add_space(6.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("附加 {}", st.session)).monospace());
                ui.label(if st.mounted {
                    RichText::new("已挂载").color(Color32::from_rgb(0x3d, 0x9a, 0x5f))
                } else {
                    RichText::new("会话就绪（未挂载）").weak()
                });
                ui.label(RichText::new(format!("{} s", st.uptime_secs)).weak());
                ui.label(
                    RichText::new(if st.cancel_requested {
                        "取消已受理"
                    } else {
                        ""
                    })
                    .weak(),
                );
                // 挂着的叫"卸载"（真去 umount），只开着会话的叫"结束会话"（让它自己退）。
                let label = if st.mounted { "卸载" } else { "结束会话" };
                if ui.button(label).clicked()
                    && let Some(a) = self.attached.as_ref()
                {
                    let _ = a.send(Command::Unmount);
                    self.app
                        .log
                        .push(format!("请求外部会话 {} 退出", st.session));
                }
                if ui.button("断开").clicked() {
                    self.attached = None;
                    self.attached_stat = None;
                }
            });
            ui.monospace(RichText::new(format!("{} → {}", st.image, st.mountpoint)).weak());
        });
        ui.add_space(6.0);
        ui.separator();
    }

    /// QZSBOX 工作台：密钥对 / 封装 / 开封 / 检视。
    ///
    /// 三条纪律，跟别的面板一样硬：
    /// 1. **口令只走小窗**：keygen / export-pub / open 都要口令，一律 helper 握手，
    ///    GUI 不出现口令框、不写一个字节；
    /// 2. **封装不需要密钥**（只要收件人公钥），所以它没有小窗；
    /// 3. 动作跑在后台线程里：封装一个几百 MB 的文件不能把界面钉死。
    fn qzsbox_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(RichText::new("QZSBOX 信封 · 工作台").strong());
        ui.label(
            RichText::new("公钥加密，收件人才能开；要口令的动作一律弹小窗，GUI 不接触字节").weak(),
        );
        ui.label(
            RichText::new(
                "也可以把文件直接拖进窗口：.qzsbox 归到开封/检视，公钥归到封装，其余当明文",
            )
            .weak()
            .small(),
        );

        let ready = self.tools.qzsbox_ready();
        // 跑着的时候别让人再点第二个动作：`start_box` 会拒绝，但那只是"点了才说"，
        // 更好的做法是按钮直接灰掉——用户一眼就知道现在在等。
        let idle = self.job.is_none();
        if let Some(job) = &self.job {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new());
                ui.label(RichText::new(&job.what).strong());
                ui.label(RichText::new(format!("{:.1} s", job.elapsed_secs())).weak());
                match job.snapshot() {
                    Some((done, total)) => {
                        let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(220.0)
                                .text(format!("{} / {}", human(done), human(total))),
                        );
                    }
                    // 没有中间点的作业（生成密钥、导出公钥）只说"在跑"，
                    // 不画一条永远 0% 的假进度条。
                    None => {
                        ui.label(RichText::new("进行中").weak());
                    }
                }
            });
            // 进度是工作线程写的，界面不主动重画就看不到它走。
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        ui.checkbox(
            &mut self.box_force,
            "输出已存在时覆盖（--force；不勾则原地报冲突）",
        );

        egui::CollapsingHeader::new("① 密钥对")
            .id_salt("box-key")
            .default_open(self.box_pub.is_none())
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("私钥");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.box_key)
                            .hint_text(p_hint("/path/to/me.key", "D:\\keys\\me.key"))
                            .desired_width(280.0),
                    );
                    ui.label("名字");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.box_name)
                            .hint_text("可选")
                            .desired_width(90.0),
                    );
                });
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(ready && idle, egui::Button::new("生成密钥对"))
                        .on_hover_text("弹小窗输口令；私钥用口令加密后落盘")
                        .clicked()
                    {
                        let key = self.box_key.trim().to_string();
                        if key.is_empty() {
                            self.app.notice = Some((false, "先给私钥路径".to_string()));
                        } else if self.out_blocked(&key) {
                            self.app.notice = Some((
                                false,
                                format!("{key} 已存在：勾「覆盖」或换个路径（旧私钥冲掉找不回）"),
                            ));
                        } else {
                            let mut args =
                                vec!["keygen".to_string(), "--out".to_string(), key.clone()];
                            let name = self.box_name.trim();
                            if !name.is_empty() {
                                args.push("--name".to_string());
                                args.push(name.to_string());
                            }
                            if self.box_force {
                                args.push("--force".to_string());
                            }
                            self.start_box("生成密钥对", args, true);
                        }
                    }
                    if ui
                        .add_enabled(
                            ready && !self.box_key.trim().is_empty(),
                            egui::Button::new("导出公钥"),
                        )
                        .on_hover_text("弹小窗输口令，解出公钥指纹并显示")
                        .clicked()
                    {
                        let key = self.box_key.trim().to_string();
                        if !std::path::Path::new(&key).exists() {
                            self.app.notice = Some((false, format!("{key} 不存在")));
                        } else {
                            self.start_box(
                                "导出公钥",
                                vec!["export-pub".to_string(), "--key".to_string(), key],
                                true,
                            );
                        }
                    }
                });
                if let Some(pubkey) = self.box_pub.clone() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("公钥").weak());
                        if ui.small_button("复制").clicked() {
                            ui.ctx().copy_text(pubkey.clone());
                        }
                    });
                    let mut shown = pubkey;
                    ui.add(
                        egui::TextEdit::multiline(&mut shown)
                            .desired_rows(2)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                }
            });

        egui::CollapsingHeader::new("② 封装（不需要口令）")
            .id_salt("box-seal")
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("box-seal-grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("收件人公钥");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_to)
                                .hint_text(p_hint("/path/to/friend.pub", "D:\\keys\\friend.pub"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("明文文件");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_in)
                                .hint_text(p_hint("/path/to/note.txt", "D:\\note.txt"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("输出胶囊");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_out)
                                .hint_text(p_hint("/path/to/note.qzsbox", "D:\\note.qzsbox"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                    });
                if ui
                    .add_enabled(ready && idle, egui::Button::new("封装"))
                    .clicked()
                {
                    let (to, inp, out) = (
                        self.box_seal_to.trim().to_string(),
                        self.box_seal_in.trim().to_string(),
                        self.box_seal_out.trim().to_string(),
                    );
                    if to.is_empty() || inp.is_empty() || out.is_empty() {
                        self.app.notice =
                            Some((false, "公钥 / 明文 / 输出 三个都要给".to_string()));
                    } else {
                        let mut args = vec![
                            "seal".to_string(),
                            "--to".to_string(),
                            to,
                            "--in".to_string(),
                            inp,
                            "--out".to_string(),
                            out,
                        ];
                        if self.box_force {
                            args.push("--force".to_string());
                        }
                        self.start_box("封装", args, false);
                    }
                }
            });

        egui::CollapsingHeader::new("③ 开封（要私钥口令）")
            .id_salt("box-open")
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("box-open-grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("我的私钥");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_key)
                                .hint_text(p_hint("/path/to/me.key", "D:\\keys\\me.key"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("胶囊");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_in)
                                .hint_text(p_hint("/path/to/in.qzsbox", "D:\\in.qzsbox"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label("输出到");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_out)
                                .hint_text(p_hint("/path/to/out.txt", "D:\\out.txt"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                    });
                if ui
                    .add_enabled(ready && idle, egui::Button::new("开封"))
                    .clicked()
                {
                    let (key, inp, out) = (
                        self.box_open_key.trim().to_string(),
                        self.box_open_in.trim().to_string(),
                        self.box_open_out.trim().to_string(),
                    );
                    if key.is_empty() || inp.is_empty() || out.is_empty() {
                        self.app.notice =
                            Some((false, "私钥 / 胶囊 / 输出 三个都要给".to_string()));
                    } else {
                        let mut args = vec![
                            "open".to_string(),
                            "--key".to_string(),
                            key,
                            "--in".to_string(),
                            inp,
                            "--out".to_string(),
                            out,
                        ];
                        if self.box_force {
                            args.push("--force".to_string());
                        }
                        self.start_box("开封", args, true);
                    }
                }
            });

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("④ 检视（只读，不用密钥）").strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.qzsbox_path)
                    .hint_text(p_hint("/path/to/x.qzsbox", "D:\\x.qzsbox"))
                    .desired_width(300.0),
            );
            if ui.button("检视").clicked() {
                let path = self.qzsbox_path.trim().to_string();
                if path.is_empty() {
                    self.app.notice = Some((false, "先给胶囊路径".to_string()));
                } else {
                    match run_qzsbox_inspect(&path) {
                        Ok(text) => {
                            self.app.log.push(format!("qzsbox inspect {path}"));
                            self.qzsbox_out = Some(text);
                        }
                        Err(e) => {
                            self.qzsbox_out = None;
                            self.app.notice = Some((false, e));
                        }
                    }
                }
            }
        });
        if let Some(out) = &self.qzsbox_out {
            match serde_json::from_str::<serde_json::Value>(out) {
                Ok(v) => {
                    egui::Grid::new("qzsbox-fields")
                        .num_columns(2)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for (k, label) in [
                                ("format", "格式"),
                                ("version", "版本"),
                                ("capsule_type", "类型"),
                                ("chunks", "分段"),
                                ("plaintext_len", "明文长度"),
                                ("total_len", "胶囊大小"),
                                ("recipient_tag", "收件人指纹"),
                                ("ephemeral_pub", "临时公钥"),
                                ("source", "来源"),
                            ] {
                                let Some(f) = v.get(k) else { continue };
                                ui.label(RichText::new(label).weak());
                                let text = match f {
                                    serde_json::Value::String(x) => x.clone(),
                                    other => other.to_string(),
                                };
                                ui.monospace(text);
                                ui.end_row();
                            }
                        });
                }
                Err(_) => {
                    egui::ScrollArea::vertical()
                        .max_height(120.0)
                        .id_salt("qzsbox-out")
                        .show(ui, |ui| {
                            for line in out.lines().take(40) {
                                ui.monospace(line);
                            }
                        });
                }
            }
        }

        // 最近一次动作的原话放在整块面板**底下**：它可能有三四行（生成密钥会
        // 打印路径、指纹、下一步命令），放中间会把下面的折叠头挤得跳来跳去。
        if let Some(msg) = self.box_msg.clone() {
            ui.add_space(6.0);
            ui.separator();
            ui.label(RichText::new("最近一次动作").weak());
            egui::ScrollArea::vertical()
                .max_height(110.0)
                .id_salt("box-msg")
                .show(ui, |ui| {
                    for line in msg.lines().take(8) {
                        ui.monospace(line);
                    }
                });
        }
    }

    /// 拖文件进窗口：按扩展名归位到对应的输入框。
    ///
    /// 只认第一个文件——这是一次"填一格"的交互，不是批量队列。
    /// 判据只看扩展名，不看内容：内容的事有 `inspect` 和 `open` 去说。
    fn accept_dropped(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        let Some(path) = dropped.first().map(|f| f.path().to_path_buf()) else {
            return;
        };
        let shown = path.display().to_string();
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());

        match classify_drop(&path, self.box_key.trim().is_empty()) {
            DropTarget::Capsule => {
                // 既可能想开、也可能只想看头：两边都填上，用户按哪个按钮都顺。
                self.box_open_in.clone_from(&shown);
                self.qzsbox_path.clone_from(&shown);
                self.app.notice = Some((true, format!("已放入「{name}」：可以开封或检视")));
            }
            DropTarget::RecipientPub => {
                self.box_seal_to.clone_from(&shown);
                self.app.notice = Some((true, format!("收件人公钥：{name}")));
            }
            DropTarget::PrivateKey => {
                self.box_key.clone_from(&shown);
                self.app.notice = Some((true, format!("私钥：{name}")));
            }
            DropTarget::Plaintext => {
                self.box_seal_in.clone_from(&shown);
                self.app.notice = Some((true, format!("明文：{name}")));
            }
        }
        self.app.log.push(format!("拖入 {shown}"));
    }

    /// 输出已存在且没勾"覆盖"？带口令的动作要先拦下来：`qzsbox` 会**先**撞
    /// 冲突退出，而小窗已经在等人输口令——用户只会看到一个永远不动的窗口。
    fn out_blocked(&self, path: &str) -> bool {
        !self.box_force && std::path::Path::new(path).exists()
    }

    /// 起一条 QZSBOX 动作。`needs_pass` 决定走不走小窗（H4 握手）还是直接跑。
    fn start_box(&mut self, what: &str, args: Vec<String>, needs_pass: bool) {
        if self.job.is_some() {
            self.app.notice = Some((false, "上一个动作还没跑完".to_string()));
            return;
        }
        let tools = self.tools.clone();
        let label = what.to_string();
        // 只有封装/开封按块流式，才有进度；生成密钥与导出公钥没有中间点。
        let mut args = args;
        if matches!(args.first().map(String::as_str), Some("seal" | "open")) {
            args.push("--progress=jsonl".to_string());
        }

        let job = Job::spawn_tracked(label.clone(), move |progress| {
            // 子进程的 stderr 一行一行地来：进度行进进度条，其余收进提示文本。
            let mut notes = String::new();
            let mut on_line = |line: &str| {
                if let Some((done, total)) = parse_progress_line(line) {
                    progress.set(done, total);
                } else if !line.trim().is_empty() {
                    notes.push_str(line);
                    notes.push('\n');
                }
            };

            // 两个平台同一条路：G2a 之后口令通道是匿名管道（Unix pipe(2) / Windows CreatePipe），
            // 不再有"Windows 不支持"这一说。
            let outcome: std::io::Result<(bool, String, String)> = if needs_pass {
                qzsfs_gui::handshake::run_box_lines(&tools, &args, &mut on_line)
                    .map(|h| (h.is_ok(), h.cli_stdout, h.cli_stderr))
            } else {
                run_qzsbox_lines(&tools.qzsbox, &args, &mut on_line)
            };
            // 进度行只进进度条：`stderr` 里原样带着那些 JSON 行，直接拼进提示文本会把
            // "最近一次动作"糊成一片 `{"t":"progress",...}`。这里按同一判据滤一遍。
            let strip_progress = |s: String| -> String {
                s.lines()
                    .filter(|l| parse_progress_line(l).is_none())
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            match outcome {
                Ok((ok, stdout, stderr)) => JobOutcome::Boxed {
                    what: label,
                    ok,
                    stdout,
                    stderr: strip_progress(stderr),
                },
                Err(e) => JobOutcome::Boxed {
                    what: label,
                    ok: false,
                    stdout: String::new(),
                    stderr: format!("起不了 qzsbox：{e}"),
                },
            }
        });
        self.job = Some(job);
        self.app.log.push(format!("qzsbox {} 开始", what));
    }

    /// 挂载面板：三种状态（没挂 / 本窗口挂着 / 附加看外部会话）各画各的。
    fn mount_panel(&mut self, ui: &mut egui::Ui, image: PathBuf, unlocked: bool) {
        // 退出以后也要留着这一行（用户得看见"后端为什么退了"），
        // 所以判据只认"是不是这个卷"，不认活没活着。
        let mine_here = self.mount.as_ref().is_some_and(|m| m.image == image);

        if let Some(m) = self.mount.as_mut().filter(|_| mine_here) {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("会话 {}", m.session)).monospace());
                ui.label(RichText::new(m.phase()).color(if m.mounted() {
                    Color32::from_rgb(0x3d, 0x9a, 0x5f)
                } else {
                    Color32::from_rgb(0x4a, 0x90, 0xd9)
                }));
                ui.label(RichText::new(format!("{:.1} s", m.elapsed_secs())).weak());
                if m.mounted() {
                    ui.add(egui::Spinner::new());
                }
            });
            ui.monospace(RichText::new(format!(
                "{} → {}（{}）",
                m.image.display(),
                m.mountpoint.display(),
                if m.rw { "读写" } else { "只读" }
            )));
            if let Some((op, done, total)) = &m.progress {
                let frac = if *total == 0 {
                    0.0
                } else {
                    (*done as f32 / *total as f32).clamp(0.0, 1.0)
                };
                ui.add(egui::ProgressBar::new(frac).text(format!("{op} {done}/{total}")));
            }
            if let Some(err) = &m.last_err {
                ui.label(
                    RichText::new(format!("· {err}")).color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
                );
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(m.mounted(), egui::Button::new("卸载"))
                    .on_hover_text("让后端先把写回缓存刷完、journal 收干净，再断内核")
                    .clicked()
                {
                    if m.request_unmount() {
                        self.app.log.push(format!("请求卸载 会话 {}", m.session));
                    } else if m.mounted() {
                        self.app.notice = Some((false, "控制通道没连上，卸载要走 CLI".into()));
                    } else {
                        // 还没挂上：直接收掉子进程（KDF 中途取消）
                        m.kill();
                        self.app.log.push("已结束未挂载的后端进程".to_string());
                    }
                }
                if ui
                    .add_enabled(m.mounted(), egui::Button::new("取消"))
                    .on_hover_text("请求后端放弃当前长操作并退出（不是 kill）")
                    .clicked()
                    && m.request_cancel()
                {
                    self.app.log.push(format!("请求取消 会话 {}", m.session));
                }
                if !m.mounted() && m.exit.is_none() && ui.button("关闭小窗").clicked() {
                    m.kill();
                }
            });
            if let Some(code) = m.exit {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("后端已退出（{code}）"))
                            .color(Color32::from_rgb(0x8a, 0x6d, 0x3b)),
                    );
                    if ui.small_button("清掉这条记录").clicked() {
                        self.mount = None;
                    }
                });
            }
            return;
        }

        ui.horizontal(|ui| {
            ui.label("挂载点");
            ui.add(
                egui::TextEdit::singleline(&mut self.mountpoint)
                    .hint_text(p_hint("/mnt/qzsfs", "S:"))
                    .desired_width(220.0),
            );
            ui.checkbox(&mut self.mount_rw, "读写");
        });
        let mount_action = Action::Mount {
            path: image.clone(),
            mountpoint: PathBuf::from(self.mountpoint.trim()),
            rw: self.mount_rw,
        };
        let mnt_ok = !self.mountpoint.trim().is_empty();
        let busy = self.job.is_some() || mine_here;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    mnt_ok && !busy && self.tools.complete(),
                    egui::Button::new("挂载"),
                )
                .on_hover_text("真起 qzsfs mount；口令仍由 qzsfs-unlock 写进管道")
                .clicked()
                && mnt_ok
            {
                match MountJob::start(
                    image.clone(),
                    PathBuf::from(self.mountpoint.trim()),
                    self.mount_rw,
                    &self.tools,
                ) {
                    Ok(m) => {
                        self.app.log.push(format!(
                            "挂载 {} → {}（会话 {}）",
                            image.display(),
                            self.mountpoint.trim(),
                            m.session
                        ));
                        self.app.notice = Some((true, "已起挂载后端，等会话就绪".to_string()));
                        self.mount = Some(m);
                    }
                    Err(e) => self.app.notice = Some((false, e)),
                }
            }
            if ui.button("复制等价命令").clicked() {
                ui.ctx().copy_text(mount_action.cli());
                self.app.log.push(format!("已复制：{}", mount_action.cli()));
            }
            ui.label(
                RichText::new(if unlocked {
                    "已解锁只是看过体摘要；挂载会再向你要一次口令"
                } else {
                    "挂载要口令：小窗里输，GUI 不接触字节"
                })
                .weak(),
            );
        });
        ui.monospace(RichText::new(mount_action.cli()).weak());

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("销毁：本版不给一键路径，见 `qzsfs destroy`；改口令在上方按钮")
                    .weak(),
            );
        });

        if !self.last_cli.is_empty() {
            ui.add_space(6.0);
            ui.monospace(RichText::new(&self.last_cli).weak());
        }
    }
}

/// `{"t":"progress","done":N,"total":M}` → `(N, M)`；别的行返回 `None`。
///
/// 手写解析而不是拉 `serde_json`：这一行只有三个字段，而且**必须容忍**
/// 残行——宁可静默跳过，也不要为一个进度数字 panic。
fn parse_progress_line(line: &str) -> Option<(u64, u64)> {
    let line = line.trim();
    if !line.starts_with('{') || !line.contains("\"t\":\"progress\"") {
        return None;
    }
    let field = |key: &str| -> Option<u64> {
        let at = line.find(key)? + key.len();
        let rest = line[at..].trim_start_matches([':', ' ']);
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end].parse().ok()
    };
    Some((field("\"done\":")?, field("\"total\":")?))
}

/// 不需要口令的子进程：起、逐行读 stderr、等退出。
///
/// 与 `handshake::run_box_lines` 的唯一区别是没有 helper、没有 fd 通道。
/// 纪律一样：stdout 也要有线程读，否则管道写满就卡死。
fn run_qzsbox_lines(
    program: &std::path::Path,
    args: &[String],
    on_line: &mut dyn FnMut(&str),
) -> std::io::Result<(bool, String, String)> {
    use std::io::BufRead;

    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let mut stdout_pipe = child.stdout.take();
    let out_thread = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(pipe) = stdout_pipe.as_mut() {
            let _ = std::io::Read::read_to_string(pipe, &mut text);
        }
        text
    });

    let mut notes = String::new();
    if let Some(pipe) = child.stderr.take() {
        for line in std::io::BufReader::new(pipe).lines().map_while(Result::ok) {
            if parse_progress_line(&line).is_none() && !line.trim().is_empty() {
                notes.push_str(&line);
                notes.push('\n');
            }
            on_line(&line);
        }
    }
    let status = child.wait()?;
    let stdout = out_thread.join().unwrap_or_default();
    let ok = status.success();
    let stderr = if ok {
        notes
    } else if notes.trim().is_empty() {
        format!("退出码 {:?}", status.code())
    } else {
        notes
    };
    Ok((ok, stdout, stderr))
}

/// 跑 `qzsbox inspect --json`。这条命令不碰密钥、耗时在毫秒级，
/// 所以可以就地跑；凡是"可能要等 KDF"的动作都不许这么干（见 `Job`）。
fn run_qzsbox_inspect(path: &str) -> Result<String, String> {
    let bin = Tools::discover().qzsbox;
    let out = std::process::Command::new(&bin)
        .args(["inspect", path, "--json"])
        .output()
        .map_err(|e| format!("起不了 {}：{e}", bin.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "qzsbox 退出码 {:?}：{}",
            out.status.code(),
            err.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 拖进来的文件要落到哪个框。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropTarget {
    /// `.qzsbox` / `.bin`：胶囊本体
    Capsule,
    /// `.pub`：收件人公钥
    RecipientPub,
    /// 私钥（没有可靠特征，只能靠"① 还空着"来猜）
    PrivateKey,
    /// 其余一律当明文
    Plaintext,
}

/// 按扩展名 + ① 是否为空决定落点。
///
/// 单独抽出来是因为这条判断**必须能测**：窗口级真拖一次成本很高（要一个真的
/// XDND 源），而"拖错框"是用户一眼就能看见的错。
fn classify_drop(path: &std::path::Path, key_slot_empty: bool) -> DropTarget {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "qzsbox" | "bin" => DropTarget::Capsule,
        "pub" => DropTarget::RecipientPub,
        _ if key_slot_empty => DropTarget::PrivateKey,
        _ => DropTarget::Plaintext,
    }
}

/// 把字节数写成"人话"（`1.5 MiB`）。界面用，判据不用——所以放 UI 层。
fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod drop_tests {
    use super::{DropTarget, classify_drop};
    use std::path::Path;

    #[test]
    fn capsule_goes_to_open_and_inspect() {
        assert_eq!(
            classify_drop(Path::new("/x/a.qzsbox"), false),
            DropTarget::Capsule
        );
        assert_eq!(
            classify_drop(Path::new("/x/a.BIN"), false),
            DropTarget::Capsule
        );
    }

    #[test]
    fn pub_goes_to_recipient() {
        assert_eq!(
            classify_drop(Path::new("/x/friend.pub"), false),
            DropTarget::RecipientPub
        );
    }

    #[test]
    fn unknown_ext_uses_key_slot_emptiness() {
        // ① 空的：先当私钥（这是用户刚打开面板最可能拖的东西）
        assert_eq!(
            classify_drop(Path::new("/x/me.key"), true),
            DropTarget::PrivateKey
        );
        // ① 已有内容：当明文
        assert_eq!(
            classify_drop(Path::new("/x/me.key"), false),
            DropTarget::Plaintext
        );
        assert_eq!(
            classify_drop(Path::new("/x/note"), true),
            DropTarget::PrivateKey
        );
    }
}
