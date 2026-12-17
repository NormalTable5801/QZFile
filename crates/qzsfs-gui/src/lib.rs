// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-gui` 的可测内核：状态机、动作、H4 握手。**不依赖 egui**。
//!
//! 分层照 UI §3.3：egui 只画状态、只发意图；所有规则（容量范围、对齐、卷标上限）
//! 都调 `qzsfs-core` / `qzsfs-format` 的现成函数（铁律 1），前端不写正则。
//!
//! 这一层能跑单元测试，所以在没有显示器的 CI 里也能验证：GUI 的可验证性
//! 不该依赖"人能看见窗口"。

pub mod actions;
pub mod agent;
pub mod control;
pub mod handshake;
pub mod i18n;
pub mod settings;
pub mod state;
