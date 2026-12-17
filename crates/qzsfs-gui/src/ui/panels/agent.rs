// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 三态保险箱面板：策略编辑、AI 会话启停、MCP 配置片段、访问时间线。

use eframe::egui::{self, Color32, RichText};

use qzsfs_gui::agent::{
    AccessMark, AgentJob, Granularity, TreeEntry, access_mark, format_ts, mcp_config_snippet,
};
use qzsfs_gui::i18n::tr;
use qzsfs_gui::state::{
    VolumeView, same_path, spawn_agent_load, spawn_agent_save, spawn_agent_verify,
};

use super::super::Gui;

const RED: Color32 = Color32::from_rgb(0xc0, 0x39, 0x2b);
const ORANGE: Color32 = Color32::from_rgb(0xd3, 0x7b, 0x00);
const BLUE: Color32 = Color32::from_rgb(0x4a, 0x90, 0xd9);
const GREEN: Color32 = Color32::from_rgb(0x3d, 0x9a, 0x5f);
const GRAY: Color32 = Color32::from_rgb(0x88, 0x88, 0x88);

impl Gui {
    /// 三态：锁态（未解锁/未挂载）、人态（挂载中）、Agent 态（broker 会话在跑）。
    pub(crate) fn vault_mode(&self, v: &VolumeView) -> (&'static str, Color32) {
        let lang = self.lang;
        if self
            .agent_job
            .as_ref()
            .is_some_and(|a| a.active() && same_path(&a.image, &v.path))
        {
            (tr(lang, "Agent 态"), BLUE)
        } else if self.mounted_here(&v.path) {
            (tr(lang, "人态"), GREEN)
        } else {
            (tr(lang, "锁态"), GRAY)
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(crate) fn agent_panel(&mut self, ui: &mut egui::Ui, idx: usize, v: &VolumeView) {
        let lang = self.lang;
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr(lang, "AI 开放粒度")).strong());
            if !self.tools.agent_ready() {
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "找不到 qzsfs-agent"),
                        self.tools.agent.display()
                    ))
                    .color(RED),
                );
            }
        });

        let loaded_here = self.agent_idx == Some(idx);
        let idle = self.job.is_none() && self.tools.complete() && self.tools.agent_ready();

        let mut do_load = false;
        let mut do_save = false;
        let mut do_verify = false;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(idle, egui::Button::new(tr(lang, "读取目录与策略")))
                .on_hover_text(tr(lang, "会弹口令小窗；策略文件不存在时按空策略处理"))
                .clicked()
            {
                do_load = true;
            }
            let can_save = idle && loaded_here && self.agent_policy.is_some();
            if ui
                .add_enabled(can_save, egui::Button::new(tr(lang, "保存策略")))
                .on_hover_text(tr(lang, "只对下一次 AI 会话生效"))
                .clicked()
            {
                do_save = true;
            }
            if ui
                .add_enabled(idle, egui::Button::new(tr(lang, "校验审计链")))
                .on_hover_text(tr(lang, "核对 HMAC 链与尾部锚点"))
                .clicked()
            {
                do_verify = true;
            }
        });
        if do_load {
            self.job = Some(spawn_agent_load(idx, v.path.clone(), self.tools.clone()));
        }
        if do_save && let Some(policy) = self.agent_policy.clone() {
            self.job = Some(spawn_agent_save(
                idx,
                v.path.clone(),
                self.tools.clone(),
                policy,
            ));
        }
        if do_verify {
            self.job = Some(spawn_agent_verify(idx, v.path.clone(), self.tools.clone()));
        }

        if !loaded_here {
            ui.label(
                RichText::new(tr(
                    lang,
                    "点击「读取目录与策略」后编辑开放粒度；启动会话使用已保存的策略，首次需先保存。",
                ))
                .weak(),
            );
        }

        if loaded_here
            && let (Some(tree), Some(mut policy)) =
                (self.agent_tree.clone(), self.agent_policy.take())
        {
            let open = tree.open_files(&policy);
            let write_only = tree.write_only_dirs(&policy);
            ui.label(
                RichText::new(format!(
                    "{} {open} · {} {write_only}",
                    tr(lang, "开放文件"),
                    tr(lang, "只写目录")
                ))
                .weak(),
            );
            if tree.truncated {
                ui.label(RichText::new(tr(lang, "目录树过大，只展示了前面一部分")).color(ORANGE));
            }
            if self.agent_dirty {
                ui.label(
                    RichText::new(tr(lang, "策略有未保存的修改（保存后对下一次会话生效）"))
                        .color(ORANGE),
                );
            }

            let entries: Vec<TreeEntry> = tree.entries.clone();
            let marks: Vec<AccessMark> = entries
                .iter()
                .map(|e| access_mark(&policy, &self.agent_audit, &e.path))
                .collect();
            let mut dirty = false;
            egui::ScrollArea::vertical()
                .id_salt("agent-tree-scroll")
                .max_height(280.0)
                .min_scrolled_height(280.0)
                .show(ui, |ui| {
                    for (entry, mark) in entries.iter().zip(marks.iter()) {
                        ui.push_id(&entry.path, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let (mark_text, mark_color) = mark_badge(lang, *mark);
                                ui.label(RichText::new(mark_text).color(mark_color));
                                let icon = if entry.kind == "dir" { "D" } else { "F" };
                                ui.monospace(format!("{icon} {} ({} B)", entry.path, entry.size));

                                let explicit = policy.rule_for(&entry.path).copied();
                                let inherited = policy.inherited(&entry.path);
                                let mut choice = explicit.map(|r| r.granularity);
                                let selected = match (choice, inherited) {
                                    (Some(g), _) => gran_label(lang, g).to_string(),
                                    (None, Some(Granularity::Read)) => {
                                        format!("{} · {}", tr(lang, "继承"), tr(lang, "只读"))
                                    }
                                    (None, Some(Granularity::WriteOnly)) => {
                                        format!("{} · {}", tr(lang, "继承"), tr(lang, "只写"))
                                    }
                                    (None, Some(Granularity::Rw)) => {
                                        format!("{} · {}", tr(lang, "继承"), tr(lang, "读写"))
                                    }
                                    (None, None) => tr(lang, "未开放（继承）").to_string(),
                                };
                                let before = choice;
                                egui::ComboBox::new(("agent-rule", &entry.path), tr(lang, "粒度"))
                                    .selected_text(selected)
                                    .width(150.0)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(
                                            &mut choice,
                                            None,
                                            tr(lang, "继承（跟随父级）"),
                                        );
                                        ui.selectable_value(
                                            &mut choice,
                                            Some(Granularity::Read),
                                            tr(lang, "只读"),
                                        );
                                        ui.selectable_value(
                                            &mut choice,
                                            Some(Granularity::Rw),
                                            tr(lang, "读写"),
                                        );
                                        if entry.kind == "dir" {
                                            ui.selectable_value(
                                                &mut choice,
                                                Some(Granularity::WriteOnly),
                                                tr(lang, "只写"),
                                            );
                                        }
                                    });
                                let mut overwrite = explicit.is_some_and(|r| r.allow_overwrite);
                                if choice != before {
                                    policy.set_rule(
                                        &entry.path,
                                        choice,
                                        choice == Some(Granularity::WriteOnly) && overwrite,
                                    );
                                    dirty = true;
                                }
                                if let Some(g) = explicit.map(|r| r.granularity)
                                    && Some(g) != inherited
                                    && inherited.is_some()
                                {
                                    ui.label(
                                        RichText::new(tr(lang, "（已覆盖父级）")).color(ORANGE),
                                    );
                                }
                                if choice == Some(Granularity::WriteOnly)
                                    && entry.kind == "dir"
                                    && ui
                                        .checkbox(&mut overwrite, tr(lang, "允许覆盖已有文件"))
                                        .changed()
                                {
                                    policy.set_rule(
                                        &entry.path,
                                        Some(Granularity::WriteOnly),
                                        overwrite,
                                    );
                                    dirty = true;
                                }
                            });
                        });
                    }
                });
            self.agent_dirty |= dirty;
            self.agent_policy = Some(policy);
        }

        ui.add_space(8.0);
        self.session_controls(ui, v);

        ui.add_space(8.0);
        ui.label(RichText::new(tr(lang, "MCP 配置片段")).strong());
        let snippet = mcp_config_snippet(&self.tools.agent);
        let mut shown = snippet.clone();
        ui.add(
            egui::TextEdit::multiline(&mut shown)
                .code_editor()
                .interactive(false)
                .desired_rows(5)
                .desired_width(f32::INFINITY),
        );
        if ui.button(tr(lang, "复制 MCP 配置")).clicked() {
            ui.ctx().copy_text(snippet);
            self.app.note(true, "MCP config copied to clipboard");
        }

        ui.add_space(8.0);
        self.audit_timeline(ui, v);
    }

    fn session_controls(&mut self, ui: &mut egui::Ui, v: &VolumeView) {
        let lang = self.lang;
        let mounted = self.mounted_here(&v.path);
        let active_info = self.agent_job.as_ref().and_then(|a| {
            (same_path(&a.image, &v.path) && a.active()).then(|| {
                (
                    a.session.clone().unwrap_or_default(),
                    a.socket.clone().unwrap_or_default(),
                    a.remaining_secs(),
                )
            })
        });
        let ended = self
            .agent_job
            .as_ref()
            .filter(|a| same_path(&a.image, &v.path) && a.exit.is_some())
            .map(|a| a.exit.unwrap_or(-1));
        let ended_err = self
            .agent_job
            .as_ref()
            .filter(|a| same_path(&a.image, &v.path) && a.exit.is_some())
            .and_then(|a| a.last_err.clone());

        let mut ttl = self.agent_ttl;
        let mut start = false;
        let mut stop = false;
        let mut dismiss = false;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::new("agent-ttl", tr(lang, "会话时长"))
                .selected_text(format!("{ttl} min"))
                .show_ui(ui, |ui| {
                    for m in [15_u64, 30, 60] {
                        ui.selectable_value(&mut ttl, m, format!("{m} min"));
                    }
                });
            let can_start = self.job.is_none()
                && self.tools.complete()
                && self.tools.agent_ready()
                && active_info.is_none()
                && !mounted;
            if ui
                .add_enabled(can_start, egui::Button::new(tr(lang, "启动 AI 会话")))
                .on_hover_text(tr(lang, "会弹口令小窗；同一卷不能同时挂载与跑 AI 会话"))
                .clicked()
            {
                start = true;
            }
            if active_info.is_some() && ui.button(tr(lang, "停止并锁定")).clicked() {
                stop = true;
            }
            if ended.is_some() && ui.button(tr(lang, "关闭会话记录")).clicked() {
                dismiss = true;
            }
        });
        self.agent_ttl = ttl;
        if start {
            match AgentJob::start(v.path.clone(), ttl, &self.tools) {
                Ok(job) => {
                    self.app
                        .log
                        .push(format!("agent session starting for {}", v.path.display()));
                    self.agent_job = Some(job);
                }
                Err(e) => self.app.note(false, e),
            }
        }
        if stop && let Some(job) = self.agent_job.as_mut() {
            let ok = job.request_stop();
            if !ok {
                job.kill();
                self.app.note(
                    false,
                    "could not stop through IPC; the agent process was killed",
                );
            } else {
                self.app.log.push("agent stop requested".to_string());
            }
        }
        if dismiss {
            self.agent_job = None;
        }

        if let Some((session, socket, remaining)) = active_info {
            ui.label(
                RichText::new(format!(
                    "{} {session} · {} {}s · socket {socket}",
                    tr(lang, "会话"),
                    tr(lang, "剩余"),
                    remaining
                ))
                .color(BLUE),
            );
        } else if let Some(code) = ended {
            ui.label(
                RichText::new(format!("{} (exit {code})", tr(lang, "会话已结束"))).color(ORANGE),
            );
            if let Some(err) = ended_err {
                ui.label(RichText::new(err).color(RED));
            }
        }
        if mounted {
            ui.label(RichText::new(tr(lang, "卷正以人态挂载：先卸载再启动 AI 会话")).weak());
        }
    }

    fn audit_timeline(&mut self, ui: &mut egui::Ui, v: &VolumeView) {
        let lang = self.lang;
        ui.label(RichText::new(tr(lang, "访问时间线")).strong());
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.agent_denied_only, tr(lang, "只看拒绝"));
            ui.checkbox(&mut self.agent_writes_only, tr(lang, "只看写入"));
            ui.label(tr(lang, "按目录"));
            ui.add(
                egui::TextEdit::singleline(&mut self.agent_dir_filter)
                    .desired_width(220.0)
                    .hint_text("/docs"),
            );
        });
        if let Some((_, note)) = self
            .agent_verified
            .as_ref()
            .filter(|(p, _)| same_path(p, &v.path))
        {
            ui.label(RichText::new(format!("{}: {note}", tr(lang, "审计校验"))).color(GREEN));
        }
        let dir_filter = self.agent_dir_filter.trim().to_ascii_lowercase();
        let dir_filter = if dir_filter.is_empty() {
            None
        } else {
            Some(if dir_filter.starts_with('/') {
                dir_filter
            } else {
                format!("/{dir_filter}")
            })
        };
        let mut rows: Vec<_> = self
            .agent_audit
            .iter()
            .filter(|e| !e.is_session_event())
            .filter(|e| !self.agent_denied_only || e.denied())
            .filter(|e| !self.agent_writes_only || e.op == "write")
            .filter(|e| {
                dir_filter
                    .as_ref()
                    .is_none_or(|d| e.path.to_ascii_lowercase().starts_with(d))
            })
            .collect();
        rows.reverse();
        if rows.is_empty() {
            ui.label(RichText::new(tr(lang, "暂无访问记录")).weak());
            return;
        }
        egui::ScrollArea::vertical()
            .id_salt("agent-audit-scroll")
            .max_height(220.0)
            .show(ui, |ui| {
                for ev in rows.into_iter().take(120) {
                    let color = if ev.denied() {
                        RED
                    } else if ev.op == "write" {
                        ORANGE
                    } else {
                        BLUE
                    };
                    let reason = ev
                        .reason
                        .as_ref()
                        .filter(|r| !r.is_empty())
                        .map_or_else(String::new, |r| format!(" · {r}"));
                    ui.label(
                        RichText::new(format!(
                            "#{} {} {} {} · {} B · {}{}",
                            ev.seq,
                            format_ts(ev.ts),
                            ev.op,
                            ev.path,
                            ev.bytes,
                            ev.result,
                            reason
                        ))
                        .color(color),
                    );
                }
            });
    }
}

fn mark_badge(lang: qzsfs_gui::i18n::Lang, mark: AccessMark) -> (&'static str, Color32) {
    match mark {
        AccessMark::Denied => (tr(lang, "被拒绝"), RED),
        AccessMark::Written => (tr(lang, "已写入"), ORANGE),
        AccessMark::Read => (tr(lang, "已读"), BLUE),
        AccessMark::OpenUntouched => (tr(lang, "开放未访问"), GRAY),
        AccessMark::Closed => (tr(lang, "未开放"), GRAY),
    }
}

fn gran_label(lang: qzsfs_gui::i18n::Lang, g: Granularity) -> &'static str {
    match g {
        Granularity::Read => tr(lang, "只读"),
        Granularity::WriteOnly => tr(lang, "只写"),
        Granularity::Rw => tr(lang, "读写"),
    }
}
