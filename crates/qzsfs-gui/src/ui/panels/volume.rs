// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 卷列表与选中卷的详情。

use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, Key, RichText};
use egui::containers::Panel;

use qzsfs_control::{Command, SessionInfo};
use qzsfs_gui::control::Attach;
use qzsfs_gui::i18n::tr;
use qzsfs_gui::state::{
    VolumeView, same_path, spawn_fsck, spawn_passwd, spawn_slot_add, spawn_unlock,
    strip_path_quotes,
};

use super::super::Gui;
use super::super::util::{default_mountpoint, human, p_hint};

impl Gui {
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
        self.agent_idx = None;
        self.agent_tree = None;
        self.agent_policy = None;
        self.agent_dirty = false;
        self.agent_verified = None;
        self.agent_audit.clear();
        self.agent_dir_filter.clear();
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
        let lang = self.lang;
        if self.mounted_here(&v.path) {
            let mine = self
                .mount
                .as_ref()
                .is_some_and(|m| m.exit.is_none() && m.mounted() && same_path(&m.image, &v.path));
            return if mine {
                tr(lang, "已挂载")
            } else {
                tr(lang, "已挂载（外部会话）")
            };
        }
        tr(lang, v.status_text())
    }
    /// 选中卷的详情。
    pub(crate) fn detail_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let Some(idx) = self.selected else {
            ui.add_space(12.0);
            ui.label(RichText::new(tr(lang, "左边选一个卷，或先建一个。")).weak());
            return;
        };
        let Some(v) = self.app.volumes.get(idx).cloned() else {
            self.selected = None;
            return;
        };

        self.detail_header(ui, &v);
        self.detail_slots(ui, idx, &v);
        self.detail_actions(ui, idx, &v);

        if let Some(body) = &v.unlocked {
            ui.add_space(6.0);
            egui::Grid::new("body-grid")
                .num_columns(2)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr(lang, "卷标"));
                    ui.monospace(&body.label);
                    ui.end_row();
                    ui.label(tr(lang, "inode 数"));
                    ui.monospace(body.inodes.to_string());
                    ui.end_row();
                    ui.label(tr(lang, "已用 / 空闲"));
                    ui.monospace(format!(
                        "{} / {} blocks ({} free)",
                        body.used_blocks,
                        body.free_blocks,
                        human(body.free_bytes)
                    ));
                    ui.end_row();
                    ui.label("journal");
                    ui.monospace(if body.journal_pending {
                        tr(lang, "未清空，先 recover")
                    } else {
                        tr(lang, "干净")
                    });
                    ui.end_row();
                    ui.label("write_ops");
                    ui.monospace(format!("{} / 2^32", body.write_ops));
                    ui.end_row();
                });
        }

        if let Some(r) = self
            .last_fsck
            .as_ref()
            .filter(|(p, _)| same_path(p, &v.path))
            .map(|(_, r)| r)
        {
            ui.add_space(6.0);
            let (mark, color) = if r.clean {
                (tr(lang, "✓ 干净"), Color32::from_rgb(0x3d, 0x9a, 0x5f))
            } else {
                (tr(lang, "✗ 有问题"), Color32::from_rgb(0xc0, 0x39, 0x2b))
            };
            ui.label(RichText::new(mark).color(color));
            ui.monospace(format!(
                "inodes {} / dirs {} / files {} / data blocks {} / issues {}",
                r.inodes, r.dirs, r.files, r.data_blocks, r.issues
            ));
        }

        ui.add_space(10.0);
        ui.separator();
        ui.label(RichText::new(tr(lang, "挂载")).strong());
        self.mount_panel(ui, v.path.clone(), v.unlocked.is_some());
        ui.add_space(10.0);
        ui.separator();
        self.agent_panel(ui, idx, &v);
    }

    /// 详情抬头：路径、状态字、超级块字段。
    fn detail_header(&self, ui: &mut egui::Ui, v: &VolumeView) {
        let lang = self.lang;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(v.path.display().to_string()).strong());
            ui.label(RichText::new(format!("· {}", self.volume_state(v))).weak());
            let (mode, color) = self.vault_mode(v);
            ui.label(RichText::new(format!("· {mode}")).strong().color(color));
        });

        egui::Grid::new("header-grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr(lang, "格式版本"));
                ui.monospace(v.header.format_ver.to_string());
                ui.end_row();
                ui.label(tr(lang, "标称容量"));
                ui.monospace(human(v.header.nominal_bytes));
                ui.end_row();
                ui.label(tr(lang, "数据块"));
                ui.monospace(format!("{} × 4 KiB", v.header.total_blocks));
                ui.end_row();
                ui.label("image_uuid");
                ui.monospace(&v.header.uuid_hex);
                ui.end_row();
                ui.label(tr(lang, "超级块 seq"));
                ui.monospace(v.header.seq.to_string());
                ui.end_row();
                ui.label(tr(lang, "密钥槽"));
                ui.monospace(format!("{} / 8 used", v.header.slots_used));
                ui.end_row();
            });
    }

    /// 密钥槽表：槽位号、类型、KDF 参数，以及追加恢复口令。
    fn detail_slots(&mut self, ui: &mut egui::Ui, idx: usize, v: &VolumeView) {
        let lang = self.lang;
        if !v.slots.is_empty() {
            ui.add_space(6.0);
            egui::Grid::new("slot-grid")
                .num_columns(3)
                .spacing([12.0, 2.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("#").weak());
                    ui.label(RichText::new(tr(lang, "类型")).weak());
                    ui.label(RichText::new(tr(lang, "KDF 参数")).weak());
                    ui.end_row();
                    for s in &v.slots {
                        ui.monospace(s.index.to_string());
                        ui.label(&s.kind);
                        ui.label(&s.params);
                        ui.end_row();
                    }
                });
        }
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "口令与恢复口令请分开备份；本软件无法找回丢失的口令。",
            ))
            .weak(),
        );
        let mounted = self.mounted_here(&v.path);
        let agent_running = self
            .agent_job
            .as_ref()
            .is_some_and(|a| a.active() && same_path(&a.image, &v.path));
        let can = self.job.is_none() && self.tools.complete() && !mounted && !agent_running;
        let btn = ui
            .add_enabled(can, egui::Button::new(tr(lang, "添加恢复口令")))
            .on_hover_text(tr(
                lang,
                "会弹口令小窗：先输当前口令，再输新的恢复口令；新口令能独立解锁同一卷",
            ));
        let btn = if mounted || agent_running {
            btn.on_disabled_hover_text(tr(lang, "先卸载卷或停止 AI 会话"))
        } else {
            btn
        };
        if btn.clicked() {
            self.job = Some(spawn_slot_add(idx, v.path.clone(), self.tools.clone()));
        }
    }

    /// 解锁 / 锁定 / 体检 / 改口令。四个动作各自弹小窗，互不为前置条件。
    fn detail_actions(&mut self, ui: &mut egui::Ui, idx: usize, v: &VolumeView) {
        let lang = self.lang;
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let idle = self.job.is_none() && self.tools.complete();
            let mounted = self.mounted_here(&v.path);
            if v.unlocked.is_none() {
                if ui
                    .add_enabled(idle, egui::Button::new(tr(lang, "解锁")))
                    .on_hover_text(tr(lang, "弹小窗输口令"))
                    .clicked()
                {
                    self.job = Some(spawn_unlock(idx, v.path.clone(), self.tools.clone()));
                }
            } else if ui
                .add_enabled(idle, egui::Button::new(tr(lang, "锁定")))
                .clicked()
            {
                if let Some(x) = self.app.volumes.get_mut(idx) {
                    x.lock();
                }
                self.last_fsck = None;
                self.app.note(true, tr(lang, "已锁定"));
            }
            if ui
                .add_enabled(idle && !mounted, egui::Button::new(tr(lang, "体检")))
                .on_hover_text(if mounted {
                    tr(lang, "先卸载再体检：挂载中扫到的是一份边写边变的镜像")
                } else {
                    tr(lang, "弹小窗输口令")
                })
                .clicked()
            {
                self.job = Some(spawn_fsck(idx, v.path.clone(), self.tools.clone()));
            }
            if ui
                .add_enabled(idle, egui::Button::new(tr(lang, "改口令")))
                .on_hover_text(tr(lang, "先输旧口令，再输新口令"))
                .clicked()
            {
                self.job = Some(spawn_passwd(idx, v.path.clone(), self.tools.clone()));
            }
        });
    }
    /// 左栏：卷列表与挂载会话列表。
    pub(crate) fn volumes_panel(&mut self, root: &mut egui::Ui) {
        let lang = self.lang;
        Panel::left("vols")
            .resizable(true)
            .default_size(280.0)
            .show(root, |ui| {
                ui.add_space(4.0);
                ui.label(RichText::new(tr(lang, "卷")).strong());
                ui.add_space(4.0);

                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.new_path)
                            .hint_text(p_hint("/path/to/qzsfs.bin", "D:\\vault.bin"))
                            .desired_width(170.0),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                    if ui.button(tr(lang, "打开")).clicked() || enter {
                        let p = PathBuf::from(strip_path_quotes(&self.new_path));
                        if p.as_os_str().is_empty() {
                            self.app.notice = Some((false, tr(lang, "先给镜像路径").to_string()));
                        } else {
                            match self.app.add_volume(p) {
                                Ok(idx) => {
                                    self.select(Some(idx));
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
                    self.select(Some(i));
                    if matches!(self.app.notice, Some((true, _))) {
                        self.app.notice = None;
                    }
                }
                if self.app.volumes.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new(tr(lang, "还没有卷。右边可以先建一个。")).weak());
                }

                ui.add_space(10.0);
                self.sessions_panel(ui);
            });
    }

    /// 左栏下半：会话目录里正在跑的挂载会话，可附加到外部会话。
    pub(crate) fn sessions_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr(lang, "挂载会话")).strong());
            ui.label(
                RichText::new(format!("{} active", self.sessions.len()))
                    .weak()
                    .small(),
            );
        });
        if self.sessions.is_empty() {
            ui.label(
                RichText::new(tr(lang, "没有正在跑的挂载会话"))
                    .weak()
                    .small(),
            );
        }
        let mut attach: Option<SessionInfo> = None;
        for s in &self.sessions {
            let mine = self.mount.as_ref().is_some_and(|m| m.session == s.session);
            let label = format!(
                "{}  ·  {}\n{}",
                s.session,
                if mine {
                    tr(lang, "本窗口")
                } else {
                    tr(lang, "外部")
                },
                s.mountpoint
            );
            ui.horizontal(|ui| {
                ui.label(RichText::new(label).small());
                if !mine && ui.small_button(tr(lang, "附加")).clicked() {
                    attach = Some(s.clone());
                }
            });
        }
        if let Some(s) = attach {
            if let Some(prev) = self
                .attached
                .as_ref()
                .map(|a| a.session.clone())
                .filter(|p| *p != s.session)
            {
                self.app.log.push(format!(
                    "switched to {} ({prev} is still running)",
                    s.session
                ));
            }
            match Attach::connect(&s) {
                Ok(a) => {
                    let _ = a.send(Command::Ping);
                    self.app
                        .log
                        .push(format!("attach to session {}", s.session));
                    self.attached = Some(a);
                    self.attached_stat = None;
                }
                Err(e) => self.app.notice = Some((false, format!("attach failed: {e}"))),
            }
        }
    }
}
