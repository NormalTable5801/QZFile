// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 挂载面板与"附加在外部会话上"的卡片。

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};

use qzsfs_control::{Command, Stat};
use qzsfs_gui::actions::Action;
use qzsfs_gui::state::{MountJob, same_path};

use super::super::Gui;
use super::super::util::p_hint;

impl Gui {
    /// 挂载面板：三种状态（没挂 / 本窗口挂着 / 附加看外部会话）各画各的。
    pub(crate) fn mount_panel(&mut self, ui: &mut egui::Ui, image: PathBuf, unlocked: bool) {
        // 退出以后也要留着这一行（用户得看见"后端为什么退了"），
        // 所以判据只认"是不是这个卷"，不认活没活着。
        let mine_here = self
            .mount
            .as_ref()
            .is_some_and(|m| same_path(&m.image, &image));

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
                    .on_hover_text("先落盘再断开")
                    .clicked()
                    && !m.request_unmount()
                {
                    self.app.notice = Some((false, "连不上后端，卸载要用命令行".into()));
                }
                if ui
                    .add_enabled(m.mounted(), egui::Button::new("取消"))
                    .on_hover_text("让后端收手并退出")
                    .clicked()
                    && m.request_cancel()
                {
                    self.app.log.push(format!("请求取消 会话 {}", m.session));
                }
                if !m.mounted() && m.exit.is_none() && ui.button("中止").clicked() {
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

        // 一个窗口只盯一个挂载会话。别的卷正挂着时不许再起一个：起第二个会把前一个的
        // 记录冲掉，盘还挂着，GUI 却没了卸载入口（只剩左栏那条"外部会话"）。
        self.mount_idle_panel(ui, image, unlocked);
    }

    /// 没有本窗口会话时的挂载面板：挂载点草稿、挂载按钮、等价命令。
    fn mount_idle_panel(&mut self, ui: &mut egui::Ui, image: PathBuf, unlocked: bool) {
        let other = self
            .mount
            .as_ref()
            .filter(|m| m.exit.is_none() && !same_path(&m.image, &image))
            .map(|m| (m.image.clone(), m.mountpoint.clone()));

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
        let busy = self.job.is_some();
        ui.horizontal(|ui| {
            let can = mnt_ok && !busy && other.is_none() && self.tools.complete();
            let btn = ui.add_enabled(can, egui::Button::new("挂载"));
            let btn = match &other {
                Some(_) => btn.on_disabled_hover_text("先卸载那个会话"),
                None => btn.on_hover_text("弹小窗输口令"),
            };
            if btn.clicked() && mnt_ok {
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
                        self.app.note(true, "正在挂载，等挂载点出现");
                        self.mount = Some(m);
                    }
                    Err(e) => self.app.note(false, e),
                }
            }
            if ui.button("复制等价命令").clicked() {
                ui.ctx().copy_text(mount_action.cli());
                self.app.log.push(format!("已复制：{}", mount_action.cli()));
            }
            ui.label(
                RichText::new(if unlocked {
                    "挂载要再输一次口令"
                } else {
                    "挂载要口令"
                })
                .weak(),
            );
        });
        if let Some((img, mnt)) = &other {
            ui.label(
                RichText::new(format!(
                    "已有挂载会话：{} → {}，先卸载它",
                    img.display(),
                    mnt.display()
                ))
                .weak(),
            );
        }
        ui.monospace(RichText::new(mount_action.cli()).weak());

        ui.add_space(8.0);
        ui.label(RichText::new("销毁卷请用 qzsfs destroy").weak());
    }

    /// 附加在**别的**会话上时（CLI 起的后端），把它的实况固定画在中央顶部。
    ///
    /// 为什么不做进某个卷的面板：附加是"看一个正在跑的进程"，跟当前选没选卷无关。
    pub(crate) fn attached_card(&mut self, ui: &mut egui::Ui) {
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
                    RichText::new("未挂载").weak()
                });
                ui.label(RichText::new(format!("{} s", st.uptime_secs)).weak());
                if st.cancel_requested {
                    ui.label(RichText::new("取消已受理").weak());
                }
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
}
