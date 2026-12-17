// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 建卷面板：三个输入，校验全部由 core 返回。

use eframe::egui::{self, Color32, RichText};

use qzsfs_gui::i18n::tr;
use qzsfs_gui::state::spawn_create;

use super::super::Gui;
use super::super::util::{human, p_hint};

impl Gui {
    /// 建卷面板：三个输入，校验全部由 core 返回。
    pub(crate) fn create_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.add_space(6.0);
        ui.label(RichText::new(tr(lang, "64 MiB–16 TiB，4 KiB 对齐")).weak());

        egui::Grid::new("create-grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(tr(lang, "镜像路径"));
                ui.add(
                    egui::TextEdit::singleline(&mut self.app.create.path)
                        .hint_text(p_hint("/home/me/qzsfs.bin", "D:\\vault.bin"))
                        .desired_width(420.0),
                );
                ui.end_row();

                ui.label(tr(lang, "标称容量"));
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.app.create.size).desired_width(120.0),
                    );
                    ui.label(RichText::new(tr(lang, "例：8G / 512M / 65536K")).weak());
                });
                ui.end_row();

                ui.label(tr(lang, "卷标"));
                ui.add(egui::TextEdit::singleline(&mut self.app.create.label).desired_width(240.0));
                ui.end_row();
            });

        let plan = self.app.create.plan();
        if let Err(e) = &plan {
            ui.label(RichText::new(format!("✗ {e}")).color(Color32::from_rgb(0xc0, 0x39, 0x2b)));
        } else if let Ok(p) = &plan {
            ui.label(
                RichText::new(format!(
                    "{} blocks, nominal {}; equivalent command: {}",
                    p.blocks,
                    human(p.nominal_bytes),
                    p.action().cli()
                ))
                .weak()
                .monospace(),
            );
        }

        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "建卷后请立即备份镜像，并添加恢复口令；丢失全部口令后数据无法恢复。",
            ))
            .weak(),
        );
        ui.horizontal(|ui| {
            let busy = self.job.is_some();
            let ready = plan.is_ok() && !busy && self.tools.complete();
            if ui
                .add_enabled(ready, egui::Button::new(tr(lang, "建卷")))
                .clicked()
                && let Ok(p) = &plan
            {
                self.job = Some(spawn_create(p.clone(), self.tools.clone()));
            }
        });
    }
}
