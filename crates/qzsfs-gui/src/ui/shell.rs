// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 每帧的编排：先把后台状态收一遍，再按"顶栏 / 左栏 / 底栏 / 中央"画。

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Key, Layout as ELayout, RichText};
use egui::containers::{CentralPanel, Panel};

use qzsfs_control::{Command, SessionInfo, list_sessions};
use qzsfs_gui::control::Attach;
use qzsfs_gui::state::{Job, same_path};

use super::Gui;
use super::util::{default_mountpoint, human, p_hint};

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
    // 找不到就继续跑：ASCII 还看得见，只是中文会变方框。不静默，日志里会留痕。
}

impl eframe::App for Gui {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.tick(root.ctx());
        self.top_bar(root);
        self.notice_tick();
        self.volumes_panel(root);
        self.log_panel(root);
        self.central_panel(root);
    }
}

impl Gui {
    /// 每帧先把后台状态收一遍：拖入、作业、挂载会话、附加会话、会话目录、日志窗口。
    pub(crate) fn tick(&mut self, ctx: &egui::Context) {
        // 拖进来的文件先归位（见 `accept_dropped`），再画界面：
        // 同一帧就能看见输入框里已经有了路径。
        self.accept_dropped(ctx);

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
        // 非 0 的**留着**，那种是"为什么退了"，得让人看见。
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
        // 日志是内存里的一段滚动窗口：只留最近 500 条。挂载跑一晚上会攒下成千上万
        // 条进度行，不砍就一直涨。
        const LOG_KEEP: usize = 500;
        if self.app.log.len() > LOG_KEEP {
            let over = self.app.log.len() - LOG_KEEP;
            self.app.log.drain(..over);
        }
        let busy = self.job.is_some();
        // 会话列表 2 s 刷一次：界面静止时也得让这条定时醒来，否则外部会话退出后
        // 左栏会一直挂着一条点不动的死条目。
        ctx.request_repaint_after(Duration::from_secs(2));
        if busy || live {
            // 作业在跑：让计时器每帧刷新，否则窗口静止时数字不动。
            ctx.request_repaint();
        }
    }

    /// 顶栏那句提示到点自己撤掉：成功 4 s、失败 12 s（要看路径）。
    pub(crate) fn notice_tick(&mut self) {
        // 提示只属于"刚发生的那个动作"：不然一小时前那句红字会一直挂在顶栏上，
        // 看起来像现在的错。
        let cur = self.app.notice.as_ref().map(|(ok, m)| (*ok, m.clone()));
        match (&cur, &self.notice_seen) {
            (Some((ok, m)), Some((seen, at))) if seen == m => {
                let keep = if *ok { 4 } else { 12 };
                if at.elapsed() >= Duration::from_secs(keep) {
                    self.app.notice = None;
                    self.notice_seen = None;
                }
            }
            (Some((_, m)), _) => self.notice_seen = Some((m.clone(), Instant::now())),
            (None, _) => self.notice_seen = None,
        }
    }

    /// 顶栏：标题、二进制缺失提示、正在跑的作业与取消。
    pub(crate) fn top_bar(&mut self, root: &mut egui::Ui) {
        Panel::top("top").show(root, |ui| {
            ui.horizontal(|ui| {
                ui.heading("QZSFS 管理台");
                ui.with_layout(ELayout::right_to_left(Align::Center), |ui| {
                    if !self.tools.complete() {
                        // 装错了就说清楚：缺哪个二进制、它去哪儿找过（同目录 → PATH）。
                        ui.label(
                            RichText::new(format!(
                                "找不到 {} 或 {}：需要口令的动作不可用",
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
                            .on_hover_text("只是不再等待，后台仍会算完")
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
                        self.app.log.push(format!("放弃等待：{}", job.what));
                        self.app.notice = Some((false, "已放弃等待".to_string()));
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
    }

    /// 底栏：内存日志。
    pub(crate) fn log_panel(&mut self, root: &mut egui::Ui) {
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
    }

    /// 中央：附加卡片、建卷、详情、QZSBOX，四段竖着排。
    pub(crate) fn central_panel(&mut self, root: &mut egui::Ui) {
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
