// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 卷列表与选中卷的详情。

use std::path::{Path, PathBuf};

use eframe::egui::{self, Color32, Key, RichText};
use egui::containers::Panel;

use qzsfs_control::{Command, SessionInfo};
use qzsfs_gui::control::Attach;
// `spawn_*` 住在 `state`：起作业的规则在模型层，这层只负责把按钮变成意图。
use qzsfs_gui::state::{VolumeView, same_path, spawn_fsck, spawn_passwd, spawn_unlock};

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
    /// 选中卷的详情。
    pub(crate) fn detail_panel(&mut self, ui: &mut egui::Ui) {
        let Some(idx) = self.selected else {
            ui.add_space(12.0);
            ui.label(RichText::new("左边选一个卷，或先建一个。").weak());
            return;
        };
        let Some(v) = self.app.volumes.get(idx).cloned() else {
            self.selected = None;
            return;
        };

        self.detail_header(ui, &v);
        Self::detail_slots(ui, &v);
        self.detail_actions(ui, idx, &v);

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
                        "未清空，先 recover"
                    } else {
                        "干净"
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

    /// 详情抬头：路径、状态字、超级块字段。
    fn detail_header(&self, ui: &mut egui::Ui, v: &VolumeView) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(v.path.display().to_string()).strong());
            ui.label(RichText::new(format!("· {}", self.volume_state(v))).weak());
        });

        egui::Grid::new("header-grid")
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                ui.label("格式版本");
                ui.monospace(v.header.format_ver.to_string());
                ui.end_row();
                ui.label("标称容量");
                ui.monospace(human(v.header.nominal_bytes));
                ui.end_row();
                ui.label("数据块");
                ui.monospace(format!("{} × 4 KiB", v.header.total_blocks));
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
    }

    /// 密钥槽表：槽位号、类型、KDF 参数。
    fn detail_slots(ui: &mut egui::Ui, v: &VolumeView) {
        if v.slots.is_empty() {
            return;
        }
        ui.add_space(6.0);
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

    /// 解锁 / 锁定 / 体检 / 改口令。四个动作各自弹小窗，互不为前置条件。
    fn detail_actions(&mut self, ui: &mut egui::Ui, idx: usize, v: &VolumeView) {
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let idle = self.job.is_none() && self.tools.complete();
            let mounted = self.mounted_here(&v.path);
            if v.unlocked.is_none() {
                if ui
                    .add_enabled(idle, egui::Button::new("解锁"))
                    .on_hover_text("弹小窗输口令")
                    .clicked()
                {
                    self.job = Some(spawn_unlock(idx, v.path.clone(), self.tools.clone()));
                }
            } else if ui.add_enabled(idle, egui::Button::new("锁定")).clicked() {
                if let Some(x) = self.app.volumes.get_mut(idx) {
                    x.lock();
                }
                self.last_fsck = None;
                self.app.note(true, "已锁定");
            }
            // 体检扫的是盘上的元数据：挂载中扫到的是一份边写边变的镜像。
            if ui
                .add_enabled(idle && !mounted, egui::Button::new("体检"))
                .on_hover_text(if mounted {
                    "先卸载再体检：挂载中扫到的是一份边写边变的镜像"
                } else {
                    "弹小窗输口令"
                })
                .clicked()
            {
                self.job = Some(spawn_fsck(idx, v.path.clone(), self.tools.clone()));
            }
            // 改口令要两段（旧 + 新）：同一个小窗、两个框、同一个 fd 写两帧。
            if ui
                .add_enabled(idle, egui::Button::new("改口令"))
                .on_hover_text("先输旧口令，再输新口令")
                .clicked()
            {
                self.job = Some(spawn_passwd(idx, v.path.clone(), self.tools.clone()));
            }
        });
    }
    /// 左栏：卷列表与挂载会话列表。
    pub(crate) fn volumes_panel(&mut self, root: &mut egui::Ui) {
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
                    // 成功提示属于上一个卷，换卷就没意义了；错误留着让人看完。
                    if matches!(self.app.notice, Some((true, _))) {
                        self.app.notice = None;
                    }
                }
                if self.app.volumes.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("还没有卷。右边可以先建一个。").weak());
                }

                ui.add_space(10.0);
                self.sessions_panel(ui);
            });
    }

    /// 左栏下半：会话目录里正在跑的挂载会话，可附加到外部会话。
    pub(crate) fn sessions_panel(&mut self, ui: &mut egui::Ui) {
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
            // 一个窗口只盯一个外部会话：换目标时说清楚，别让人以为前一个停了。
            if let Some(prev) = self
                .attached
                .as_ref()
                .map(|a| a.session.clone())
                .filter(|p| *p != s.session)
            {
                self.app
                    .log
                    .push(format!("附加换成 {}（{prev} 仍在跑）", s.session));
            }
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
    }
}
