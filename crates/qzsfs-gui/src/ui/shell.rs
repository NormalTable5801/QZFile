// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 每帧的编排：先把后台状态收一遍，再按"顶栏 / 左栏 / 底栏 / 中央"画。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout as ELayout, RichText};
use egui::containers::{CentralPanel, Panel};

use qzsfs_control::list_sessions;
use qzsfs_gui::i18n::tr;
use qzsfs_gui::state::{Job, strip_path_quotes};

use super::Gui;
use super::util::human;

/// 启动窗口。`initial` 是可选的第一条路径（命令行参数或桌面"打开方式"）。
pub(crate) fn run(initial: Option<String>) -> eframe::Result {
    // 标题要在建窗口前定下来，所以这里独立读一次设置；`Gui::new` 读的是同一个文件。
    let title = tr(
        qzsfs_gui::settings::Settings::load().0.lang.resolve(),
        "QZSFS 管理台",
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1080.0, 720.0])
            .with_min_inner_size([880.0, 560.0])
            .with_title(title),
        ..Default::default()
    };
    eframe::run_native(
        title,
        options,
        Box::new(move |cc| {
            init_ctx(&cc.egui_ctx);
            let mut gui = Gui::new();
            if let Some(path) = initial.as_ref() {
                match gui.app.add_volume(PathBuf::from(strip_path_quotes(path))) {
                    Ok(idx) => gui.selected = Some(idx),
                    Err(e) => gui.app.notice = Some((false, e)),
                }
            }
            Ok(Box::new(gui))
        }),
    )
}

/// 窗口与无头测试共用的上下文准备。测试也走这条，界面差异就不会来自"测试没装字体"。
pub(crate) fn init_ctx(ctx: &egui::Context) {
    // 缺字形画空框。默认策略是 panic：系统字体少一个 "✓" 就让整个界面挂掉，
    // 对一个本地文件管理器来说这是纯粹的可用性事故。
    ctx.set_missing_glyph_policy(egui::epaint::text::MissingGlyphPolicy::Tofu);
    install_cjk_font(ctx);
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
}

impl eframe::App for Gui {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(root);
    }
}

impl Gui {
    /// 画一帧。窗口入口与无头测试走同一条路，界面差异只可能来自状态，不会来自"测试画法"。
    pub(crate) fn draw(&mut self, root: &mut egui::Ui) {
        self.tick(root.ctx());
        self.top_bar(root);
        self.notice_tick();
        self.volumes_panel(root);
        self.log_panel(root);
        self.central_panel(root);
        self.settings_window(root.ctx());
    }
}

impl Gui {
    /// 每帧先把后台状态收一遍：拖入、作业、挂载会话、附加会话、会话目录、日志窗口。
    pub(crate) fn tick(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        self.accept_dropped(ctx);

        if let Some(done) = self.job.as_mut().and_then(Job::poll) {
            self.job = None;
            self.apply_job(done);
        }
        let mut live = false;
        if let Some(m) = self.mount.as_mut() {
            m.poll();
            live = m.exit.is_none();
        }
        if let Some(a) = self.agent_job.as_mut() {
            let before = a.exit;
            a.poll();
            let after = a.exit;
            if before.is_none() && after.is_some() {
                let session = a.session.clone().unwrap_or_else(|| "?".to_string());
                let code = after.unwrap_or(-1);
                self.app
                    .log
                    .push(format!("agent session {session} ended (exit {code})"));
                if let Some(err) = a.last_err.clone() {
                    self.app.log.push(err.clone());
                    self.app.note(false, err);
                }
            }
            if a.active() {
                live = true;
            }
        }
        if self.agent_audit_at.elapsed() >= Duration::from_secs(1) {
            self.agent_audit = self
                .selected
                .and_then(|i| self.app.volumes.get(i))
                .map(|v| qzsfs_gui::agent::load_audit(&v.header.uuid_hex))
                .unwrap_or_default();
            self.agent_audit_at = Instant::now();
        }
        let finished = self.mount.as_ref().and_then(|m| {
            (m.exit == Some(0)).then(|| (m.session.clone(), m.mountpoint.display().to_string()))
        });
        if let Some((session, mnt)) = finished {
            self.mount = None;
            self.app
                .log
                .push(format!("session {session} finished; {mnt} detached"));
        }
        if let Some(a) = self.attached.as_mut() {
            for ev in a.drain() {
                if let qzsfs_control::Event::Stat { stat } = ev {
                    self.attached_stat = Some(stat);
                }
            }
            if a.closed() {
                let name = self
                    .attached_stat
                    .as_ref()
                    .map_or_else(|| tr(lang, "会话").to_string(), |s| s.session.clone());
                self.attached = None;
                self.attached_stat = None;
                self.sessions_at = Instant::now() - Duration::from_secs(10);
                self.app.log.push(format!("session {name} ended"));
            } else {
                live = true;
            }
        }
        if self.sessions_at.elapsed() >= Duration::from_secs(2) {
            self.sessions = list_sessions(&qzsfs_control::session_dir());
            self.sessions_at = Instant::now();
        }
        const LOG_KEEP: usize = 500;
        if self.app.log.len() > LOG_KEEP {
            let over = self.app.log.len() - LOG_KEEP;
            self.app.log.drain(..over);
        }
        let busy = self.job.is_some();
        ctx.request_repaint_after(Duration::from_secs(2));
        if busy || live {
            ctx.request_repaint();
        }
    }

    /// 顶栏那句提示到点自己撤掉：成功 4 s、失败 12 s（要看路径）。
    pub(crate) fn notice_tick(&mut self) {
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
        let lang = self.lang;
        Panel::top("top").show(root, |ui| {
            ui.horizontal(|ui| {
                ui.heading(tr(lang, "QZSFS 管理台"));
                if let (Some(tree), Some(policy)) = (&self.agent_tree, &self.agent_policy)
                    && self
                        .selected
                        .and_then(|i| self.app.volumes.get(i))
                        .is_some_and(|_| self.agent_idx == self.selected)
                {
                    let open = tree.open_files(policy);
                    let write_only = tree.write_only_dirs(policy);
                    let session = self.agent_job.as_ref().filter(|a| a.active()).map(|a| {
                        let left = a.remaining_secs();
                        left.div_ceil(60)
                    });
                    let mut text = format!(
                        "{} {open} · {} {write_only}",
                        tr(lang, "开放文件"),
                        tr(lang, "只写目录")
                    );
                    if let Some(mins) = session {
                        text.push_str(&format!(" · {} {mins} min", tr(lang, "会话剩余")));
                    }
                    ui.label(RichText::new(text).weak());
                }
                ui.with_layout(ELayout::right_to_left(Align::Center), |ui| {
                    // 设置放在最右（右起布局里第一个加的就是最右边那个）。
                    if ui.button(tr(lang, "设置")).clicked() {
                        self.settings_open = true;
                    }
                    ui.separator();
                    if self.elevated {
                        ui.label(
                            RichText::new(tr(lang, "已提权运行（root）：挂载已禁用"))
                                .color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
                        )
                        .on_hover_text(tr(
                            lang,
                            "挂载需要普通用户身份：root 挂载会让挂载点与文件属主变成 root，且本进程的防 dump 失效",
                        ));
                    }
                    if !self.tools.complete() {
                        ui.label(
                            RichText::new(format!(
                                "cannot find {} or {}: actions that need a passphrase are unavailable",
                                self.tools.cli.display(),
                                self.tools.helper.display()
                            ))
                            .color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
                        );
                    }
                    let mut cancel = false;
                    if let Some(job) = &self.job {
                        if ui
                            .button(tr(lang, "取消等待"))
                            .on_hover_text(tr(lang, "只是不再等待，后台仍会算完"))
                            .clicked()
                        {
                            cancel = true;
                        }
                        ui.add(egui::Spinner::new());
                        ui.label(
                            RichText::new(format!("{}… {:.1} s", job.what, job.elapsed_secs()))
                                .color(Color32::from_rgb(0x4a, 0x90, 0xd9)),
                        );
                        if let Some((done, total)) = job.snapshot() {
                            ui.add(
                                egui::ProgressBar::new(done as f32 / total as f32)
                                    .desired_width(220.0)
                                    .text(format!("{} / {}", human(done), human(total))),
                            );
                        }
                    }
                    if cancel && let Some(job) = self.job.take() {
                        self.app.log.push(format!("gave up waiting: {}", job.what));
                        self.app.notice = Some((false, tr(lang, "已放弃等待").to_string()));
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
        let lang = self.lang;
        Panel::bottom("log")
            .resizable(true)
            .default_size(140.0)
            .size_range(90.0..=320.0)
            .show(root, |ui| {
                ui.set_min_height(110.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(tr(lang, "日志")).strong());
                    if ui.small_button(tr(lang, "清空")).clicked() {
                        self.app.log.clear();
                    }
                });
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for line in self.app.log.iter().rev().take(200) {
                        ui.monospace(line);
                    }
                });
            });
    }

    /// 中央：附加卡片、建卷、详情、QZSBOX，四段竖着排。
    pub(crate) fn central_panel(&mut self, root: &mut egui::Ui) {
        let lang = self.lang;
        CentralPanel::default().show(root, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    self.attached_card(ui);
                    egui::CollapsingHeader::new(RichText::new(tr(lang, "新建卷")).strong())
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
