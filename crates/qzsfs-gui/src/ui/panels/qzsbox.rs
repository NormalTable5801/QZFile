// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSBOX 工作台：密钥对、封装、开封、检视。

use eframe::egui::{self, Color32, RichText};

use super::super::Gui;
use super::super::jobs::run_qzsbox_inspect;
use super::super::util::p_hint;

impl Gui {
    /// QZSBOX 工作台：密钥对 / 封装 / 开封 / 检视，五段各自成方法。
    ///
    /// 三条纪律：口令只走小窗，封装不需要密钥，动作跑在后台线程里。
    pub(crate) fn qzsbox_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.label(RichText::new("QZSBOX 信封").strong());
        ui.label(
            RichText::new(
                "拖入文件：卷镜像进左栏；.qzsbox 进开封与检视；.pub 进收件人公钥；其余进私钥或明文",
            )
            .weak()
            .small(),
        );

        let ready = self.tools.qzsbox_ready();
        if !ready {
            // 缺这个二进制时按钮全是灰的：不说一声，用户只会以为界面卡了。
            ui.label(
                RichText::new(format!(
                    "找不到 {}：这一栏的动作都用不了",
                    self.tools.qzsbox.display()
                ))
                .color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
            );
        }
        // 跑着的时候别让人再点第二个动作：`start_box` 会拒绝，但那只是"点了才说"，
        // 更好的做法是按钮直接灰掉，用户一眼就知道现在在等。
        let idle = self.job.is_none();
        ui.checkbox(&mut self.box_force, "输出文件已存在时覆盖")
            .on_hover_text("不勾时遇到同名文件直接报错");

        self.box_key_panel(ui, ready, idle);
        self.box_seal_panel(ui, ready, idle);
        self.box_open_panel(ui, ready, idle);
        self.box_inspect_panel(ui, ready);
        self.box_msg_panel(ui);
    }

    fn box_key_panel(&mut self, ui: &mut egui::Ui, ready: bool, idle: bool) {
        egui::CollapsingHeader::new("密钥对")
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
                        .on_hover_text("弹小窗输口令")
                        .clicked()
                    {
                        let key = self.box_key.trim().to_string();
                        if key.is_empty() {
                            self.app.notice = Some((false, "先给私钥路径".to_string()));
                        } else if self.out_blocked(&key) {
                            self.app.notice =
                                Some((false, format!("{key} 已存在；覆盖会冲掉旧私钥且找不回")));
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
                        .on_hover_text("弹小窗输口令")
                        .clicked()
                    {
                        let key = self.box_key.trim().to_string();
                        if !std::path::Path::new(&key).exists() {
                            self.app.notice = Some((false, format!("{key} 不存在")));
                        } else {
                            // 记下这把钥匙：公钥回来时才知道该把它挂在谁名下。
                            self.box_pub_pending = Some(key.clone());
                            self.start_box(
                                "导出公钥",
                                vec!["export-pub".to_string(), "--key".to_string(), key],
                                true,
                            );
                        }
                    }
                });
                // 公钥只对"导出它的那把私钥"有效：换了私钥路径就不再显示，
                // 免得复制出去一把对不上的公钥。
                if let Some((_, pubkey)) = self
                    .box_pub
                    .clone()
                    .filter(|(k, _)| *k == self.box_key.trim())
                {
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
    }

    fn box_seal_panel(&mut self, ui: &mut egui::Ui, ready: bool, idle: bool) {
        egui::CollapsingHeader::new("封装")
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
    }

    fn box_open_panel(&mut self, ui: &mut egui::Ui, ready: bool, idle: bool) {
        egui::CollapsingHeader::new("开封")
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
                    } else if self.out_blocked(&out) {
                        // 输出已存在又没勾覆盖：先拦下来。放过去的话，小窗会先弹出来
                        // 等口令，用户输完才被告知目标已存在，白输一遍。
                        self.app.notice = Some((
                            false,
                            format!("{out} 已存在；勾「输出文件已存在时覆盖」，或换个输出路径"),
                        ));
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
    }

    fn box_inspect_panel(&mut self, ui: &mut egui::Ui, ready: bool) {
        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("检视").strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.qzsbox_path)
                    .hint_text(p_hint("/path/to/x.qzsbox", "D:\\x.qzsbox"))
                    .desired_width(300.0),
            );
            // 检视也要跑 `qzsbox inspect`：缺这个二进制时跟上面几段一样灰掉。
            if ui.add_enabled(ready, egui::Button::new("读取")).clicked() {
                let path = self.qzsbox_path.trim().to_string();
                if path.is_empty() {
                    self.app.notice = Some((false, "先给胶囊路径".to_string()));
                } else {
                    match run_qzsbox_inspect(&self.tools, &path) {
                        Ok(text) => {
                            self.app.log.push(format!("qzsbox inspect {path}"));
                            // 连文件一起记：路径改了就不再显示旧字段表。
                            self.qzsbox_out = Some((path, text));
                        }
                        Err(e) => {
                            self.qzsbox_out = None;
                            self.app.notice = Some((false, e));
                        }
                    }
                }
            }
        });
        // 字段表只属于"读的那一刻那个文件"：输入框改过就不画，免得对错了胶囊。
        let inspected = self
            .qzsbox_out
            .as_ref()
            .filter(|(p, _)| *p == self.qzsbox_path.trim())
            .map(|(_, text)| text.clone());
        if let Some(out) = &inspected {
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
    }

    fn box_msg_panel(&mut self, ui: &mut egui::Ui) {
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
}
