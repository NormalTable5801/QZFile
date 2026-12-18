// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! QZSBOX 工作台：密钥对、封装、开封、检视。

use eframe::egui::{self, Color32, RichText};

use super::super::Gui;
use super::super::jobs::run_qzsbox_inspect;
use super::super::util::p_hint;
use qzsfs_gui::i18n::tr;
use qzsfs_gui::state::strip_path_quotes;

impl Gui {
    /// QZSBOX 工作台：密钥对 / 封装 / 开封 / 检视，五段各自成方法。
    ///
    /// 三条纪律：口令只走小窗，封装不需要密钥，动作跑在后台线程里。
    pub(crate) fn qzsbox_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.add_space(6.0);
        ui.label(RichText::new(tr(lang, "QZSBOX 信封")).strong());
        ui.label(
            RichText::new(tr(
                lang,
                "拖入文件：卷镜像进左栏；.qzsbox 进开封与检视；.pub 进收件人公钥；其余进私钥或明文",
            ))
            .weak()
            .small(),
        );

        let ready = self.tools.qzsbox_ready();
        if !ready {
            ui.label(
                RichText::new(format!(
                    "{} not found: this panel's actions are unavailable",
                    self.tools.qzsbox.display()
                ))
                .color(Color32::from_rgb(0xc0, 0x39, 0x2b)),
            );
        }
        let idle = self.job.is_none();
        ui.checkbox(&mut self.box_force, tr(lang, "输出文件已存在时覆盖"))
            .on_hover_text(tr(lang, "不勾时遇到同名文件直接报错"));

        self.box_key_panel(ui, ready, idle);
        self.box_seal_panel(ui, ready, idle);
        self.box_open_panel(ui, ready, idle);
        self.box_inspect_panel(ui, ready);
        self.box_msg_panel(ui);
    }

    fn box_key_panel(&mut self, ui: &mut egui::Ui, ready: bool, idle: bool) {
        let lang = self.lang;
        egui::CollapsingHeader::new(tr(lang, "密钥对"))
            .id_salt("box-key")
            .default_open(self.box_pub.is_none())
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(tr(lang, "私钥"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.box_key)
                            .hint_text(p_hint("/path/to/me.key", "D:\\keys\\me.key"))
                            .desired_width(280.0),
                    );
                    ui.label(tr(lang, "名字"));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.box_name)
                            .hint_text(tr(lang, "可选"))
                            .desired_width(90.0),
                    );
                });
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(ready && idle, egui::Button::new(tr(lang, "生成密钥对")))
                        .on_hover_text(tr(lang, "弹小窗输口令"))
                        .clicked()
                    {
                        let key = strip_path_quotes(&self.box_key).to_string();
                        if key.is_empty() {
                            self.app.notice = Some((false, tr(lang, "先给私钥路径").to_string()));
                        } else if self.out_blocked(&key) {
                            self.app.notice =
                                Some((false, format!("{key} already exists; overwriting destroys the old key for good")));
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
                            self.start_box(tr(lang, "生成密钥对"), args, true);
                        }
                    }
                    if ui
                        .add_enabled(
                            ready && !strip_path_quotes(&self.box_key).is_empty(),
                            egui::Button::new(tr(lang, "导出公钥")),
                        )
                        .on_hover_text(tr(lang, "弹小窗输口令"))
                        .clicked()
                    {
                        let key = strip_path_quotes(&self.box_key).to_string();
                        if !std::path::Path::new(&key).exists() {
                            self.app.notice = Some((false, format!("{key} does not exist")));
                        } else {
                            self.box_pub_pending = Some(key.clone());
                            self.start_box(
                                tr(lang, "导出公钥"),
                                vec!["export-pub".to_string(), "--key".to_string(), key],
                                true,
                            );
                        }
                    }
                });
                if let Some((_, pubkey)) = self
                    .box_pub
                    .clone()
                    .filter(|(k, _)| *k == strip_path_quotes(&self.box_key))
                {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(tr(lang, "公钥")).weak());
                        if ui.small_button(tr(lang, "复制")).clicked() {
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
        let lang = self.lang;
        egui::CollapsingHeader::new(tr(lang, "封装"))
            .id_salt("box-seal")
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("box-seal-grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(tr(lang, "收件人公钥"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_to)
                                .hint_text(p_hint("/path/to/friend.pub", "D:\\keys\\friend.pub"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label(tr(lang, "明文文件"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_in)
                                .hint_text(p_hint("/path/to/note.txt", "D:\\note.txt"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label(tr(lang, "输出胶囊"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_seal_out)
                                .hint_text(p_hint("/path/to/note.qzsbox", "D:\\note.qzsbox"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                    });
                if ui
                    .add_enabled(ready && idle, egui::Button::new(tr(lang, "封装")))
                    .clicked()
                {
                    let (to, inp, out) = (
                        strip_path_quotes(&self.box_seal_to).to_string(),
                        strip_path_quotes(&self.box_seal_in).to_string(),
                        strip_path_quotes(&self.box_seal_out).to_string(),
                    );
                    if to.is_empty() || inp.is_empty() || out.is_empty() {
                        self.app.notice =
                            Some((false, tr(lang, "公钥 / 明文 / 输出 三个都要给").to_string()));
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
                        self.start_box(tr(lang, "封装"), args, false);
                    }
                }
            });
    }

    fn box_open_panel(&mut self, ui: &mut egui::Ui, ready: bool, idle: bool) {
        let lang = self.lang;
        egui::CollapsingHeader::new(tr(lang, "开封"))
            .id_salt("box-open")
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("box-open-grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(tr(lang, "我的私钥"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_key)
                                .hint_text(p_hint("/path/to/me.key", "D:\\keys\\me.key"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label(tr(lang, "胶囊"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_in)
                                .hint_text(p_hint("/path/to/in.qzsbox", "D:\\in.qzsbox"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                        ui.label(tr(lang, "输出到"));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.box_open_out)
                                .hint_text(p_hint("/path/to/out.txt", "D:\\out.txt"))
                                .desired_width(320.0),
                        );
                        ui.end_row();
                    });
                if ui
                    .add_enabled(ready && idle, egui::Button::new(tr(lang, "开封")))
                    .clicked()
                {
                    let (key, inp, out) = (
                        strip_path_quotes(&self.box_open_key).to_string(),
                        strip_path_quotes(&self.box_open_in).to_string(),
                        strip_path_quotes(&self.box_open_out).to_string(),
                    );
                    if key.is_empty() || inp.is_empty() || out.is_empty() {
                        self.app.notice =
                            Some((false, tr(lang, "私钥 / 胶囊 / 输出 三个都要给").to_string()));
                    } else if self.out_blocked(&out) {
                        self.app.notice = Some((
                            false,
                            format!(
                                "{out} already exists; enable overwrite or pick another output path"
                            ),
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
                        self.start_box(tr(lang, "开封"), args, true);
                    }
                }
            });
    }

    fn box_inspect_panel(&mut self, ui: &mut egui::Ui, ready: bool) {
        let lang = self.lang;
        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new(tr(lang, "检视")).strong());
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.qzsbox_path)
                    .hint_text(p_hint("/path/to/x.qzsbox", "D:\\x.qzsbox"))
                    .desired_width(300.0),
            );
            if ui
                .add_enabled(ready, egui::Button::new(tr(lang, "读取")))
                .clicked()
            {
                let path = strip_path_quotes(&self.qzsbox_path).to_string();
                if path.is_empty() {
                    self.app.notice = Some((false, tr(lang, "先给胶囊路径").to_string()));
                } else {
                    match run_qzsbox_inspect(&self.tools, &path) {
                        Ok(text) => {
                            self.app.log.push(format!("qzsbox inspect {path}"));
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
        let inspected = self
            .qzsbox_out
            .as_ref()
            .filter(|(p, _)| *p == strip_path_quotes(&self.qzsbox_path))
            .map(|(_, text)| text.clone());
        if let Some(out) = &inspected {
            match serde_json::from_str::<serde_json::Value>(out) {
                Ok(v) => {
                    egui::Grid::new("qzsbox-fields")
                        .num_columns(2)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for (k, label) in [
                                ("format", tr(lang, "格式")),
                                ("version", tr(lang, "版本")),
                                ("capsule_type", tr(lang, "类型")),
                                ("chunks", tr(lang, "分段")),
                                ("plaintext_len", tr(lang, "明文长度")),
                                ("total_len", tr(lang, "胶囊大小")),
                                ("recipient_tag", tr(lang, "收件人指纹")),
                                ("ephemeral_pub", tr(lang, "临时公钥")),
                                ("source", tr(lang, "来源")),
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
        let lang = self.lang;
        if let Some(msg) = self.box_msg.clone() {
            ui.add_space(6.0);
            ui.separator();
            ui.label(RichText::new(tr(lang, "最近一次动作")).weak());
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
