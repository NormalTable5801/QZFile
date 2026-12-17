// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! `qzsfs-unlock`：**只做一件事**：把用户敲的口令写进继承来的管道，然后退出。
//!
//! 为什么它必须是一个独立的最小二进制（docs/UI-ASSESSMENT.md §3.4）：
//! 长驻 GUI 有 200+ 依赖、GPU 驱动、文件对话框，任何一块都可能把口令留在内存里。
//! 让口令只经过这个进程，就把"口令是否残留在 GUI 里"从概率问题变成结构问题：
//! GUI 只持有 fd 编号，从头到尾没向管道写过一次字节。
//!
//! 这个二进制**不链** `qzsfs-core` / `qzsfs-crypto`：它不派生任何密钥，
//! 连"顺手校验一下口令对不对"的能力都没有，那是 mount 的事。
//!
//! 退出码：
//! - `0` 已写入一帧（`[u32 LE 长度][字节]`）
//! - `3` 用户取消 / 输入为空 / 管道先关（对端已退出，写不进去）
//! - `4` 写管道失败（`EPIPE` 之类）
//! - `1` 参数错误

#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile supports Windows and Linux only");

use std::io::{Read, Write};

use eframe::egui;
use std::process::ExitCode;

use zeroize::Zeroizing;

/// 只留 ASCII 可见字符与空格：中文、控制字符、零宽、全角一律滤掉。
fn only_printable_ascii(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect()
}

/// 口令缓冲。`Debug` 只打印长度；`Drop` 与 `clear` 都擦。
#[derive(Default)]
struct Secret {
    buf: String,
}

impl Secret {
    fn new() -> Self {
        Self {
            buf: String::with_capacity(128),
        }
    }
    fn push(&mut self, raw: &str) {
        self.buf.push_str(&only_printable_ascii(raw));
    }
    fn pop(&mut self) {
        self.buf.pop();
    }
    fn clear(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
        self.buf.clear();
    }
    fn as_bytes(&self) -> &[u8] {
        self.buf.as_bytes()
    }
    fn len(&self) -> usize {
        self.buf.len()
    }
    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.clear();
    }
}

/// 往继承来的 fd 写一帧。Unix 上 `open("/proc/self/fd/<n>")` 重开同一个管道对象：
/// 不用 `from_raw_fd`（要 unsafe，本仓禁用），所有权也清楚。
///
/// Windows 没有 `/proc/self/fd`（G2）：GUI 递过来的写端就是本进程的 **stdout**，
/// 所以那边只认 `--fd=1`；别的编号直接报错，不猜。
fn write_to_fd(fd: i32, pass: &[u8]) -> Result<(), String> {
    if fd == 1 {
        let stdout = std::io::stdout();
        let mut lock = stdout.lock();
        qzsfs_format::pass_frame::write_frame(&mut lock, pass).map_err(|e| e.to_string())?;
        return lock.flush().map_err(|e| e.to_string());
    }
    #[cfg(unix)]
    {
        let path = format!("/proc/self/fd/{fd}");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|e| format!("cannot open {path}: {e}"))?;
        qzsfs_format::pass_frame::write_frame(&mut f, pass).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        let _ = pass;
        Err(format!(
            "--fd={fd}: only 1 (stdout) is supported on Windows, which is the write end the GUI passes in"
        ))
    }
}

/// 命令行参数。`fd` 没给就是参数错误，所以在解析阶段就要定下来。
struct Cli {
    fd: i32,
    from_stdin: bool,
    title: String,
    prompt: String,
    prompt2: String,
    action: String,
    frames: usize,
}

/// 取 `<flag> <value>` 里的值；缺值报错文案带上 flag 名。
fn value_of(args: &[String], i: usize, flag: &str) -> Result<String, String> {
    args.get(i + 1)
        .cloned()
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut fd: Option<i32> = None;
    let mut from_stdin = false;
    let mut title = "Unlock".to_string();
    let mut prompt = "Passphrase (ASCII)".to_string();
    let mut prompt2 = "New passphrase".to_string();
    let mut action = "Unlock".to_string();
    let mut frames = 1usize;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(rest) = a.strip_prefix("--fd=") {
            fd = Some(match rest.parse::<i32>() {
                Ok(n) if n >= 0 => n,
                _ => {
                    return Err(format!(
                        "--fd=<n> expects a non-negative integer fd, not {rest:?}"
                    ));
                }
            });
            i += 1;
            continue;
        }
        match a {
            "--from-stdin" => {
                from_stdin = true;
                i += 1;
            }
            "--frames" => {
                frames = match args.get(i + 1).and_then(|v| v.parse::<usize>().ok()) {
                    Some(n @ (1 | 2)) => n,
                    _ => return Err("--frames accepts only 1 or 2".to_string()),
                };
                i += 2;
            }
            "--title" => {
                title = value_of(args, i, a)?;
                i += 2;
            }
            "--action" => {
                action = value_of(args, i, a)?;
                i += 2;
            }
            "--prompt" => {
                prompt = value_of(args, i, a)?;
                i += 2;
            }
            "--prompt2" => {
                prompt2 = value_of(args, i, a)?;
                i += 2;
            }
            _ => {
                return Err(format!(
                    "unknown argument {a}\nusage: qzsfs-unlock --fd=<n> [--title TITLE] [--prompt PROMPT] [--prompt2 PROMPT] [--action VERB] [--frames 1|2]\n      qzsfs-unlock --fd=<n> --from-stdin    (scripts/CI: read the passphrase from stdin)"
                ));
            }
        }
    }

    let Some(fd) = fd else {
        return Err(
            "--fd=<n> is required: this binary only writes the passphrase into an inherited pipe; it never prints or stores it".to_string(),
        );
    };
    Ok(Cli {
        fd,
        from_stdin,
        title,
        prompt,
        prompt2,
        action,
        frames,
    })
}

/// 脚本 / CI 路径：不建窗口，从 stdin 读一行。GUI 不走这里。
fn run_stdin(fd: i32) -> ExitCode {
    let mut raw = Zeroizing::new(String::new());
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        eprintln!("reading stdin failed: {e}");
        return ExitCode::from(3);
    }
    let pass = Zeroizing::new(only_printable_ascii(raw.trim_end_matches(['\r', '\n'])));
    if pass.is_empty() {
        return ExitCode::from(3);
    }
    match write_to_fd(fd, pass.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("writing to the passphrase pipe failed: {e}");
            ExitCode::from(4)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = qz_cli_support::args();
    let cli = match parse_args(&args) {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    if cli.from_stdin {
        return run_stdin(cli.fd);
    }
    gui(
        cli.fd,
        &cli.title,
        &cli.prompt,
        &cli.prompt2,
        &cli.action,
        cli.frames,
    )
}

/// 结果：已写入 / 取消 / 写失败。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Written,
    Cancelled,
    WriteFailed,
}

struct UnlockApp {
    fd: i32,
    title: String,
    prompt: String,
    prompt2: String,
    action: String,
    /// 要几段口令：2 时多一个「新口令」框。
    frames: usize,
    secret: Secret,
    /// 第二段（只有 `frames == 2` 用）。
    secret2: Secret,
    /// 还没把 egui 焦点交给口令框（首个 `password_field` 帧里做，用控件自己的 id）。
    want_focus: bool,
    /// 抢系统焦点的尝试次数：首帧窗口可能还没被窗口管理器映射出来。
    focus_tries: u32,
    outcome: Option<Outcome>,
    error: Option<String>,
}

impl UnlockApp {
    fn new(fd: i32, title: &str, prompt: &str, prompt2: &str, action: &str, frames: usize) -> Self {
        Self {
            fd,
            title: title.to_string(),
            prompt: prompt.to_string(),
            prompt2: prompt2.to_string(),
            action: action.to_string(),
            frames,
            secret: Secret::new(),
            secret2: Secret::new(),
            want_focus: true,
            focus_tries: 0,
            outcome: None,
            error: None,
        }
    }

    fn submit(&mut self) {
        if self.secret.is_empty() {
            self.error = Some("passphrase must not be empty".to_string());
            return;
        }
        if self.frames == 2 && self.secret2.is_empty() {
            self.error = Some("new passphrase must not be empty".to_string());
            return;
        }
        if let Err(e) = write_to_fd(self.fd, self.secret.as_bytes()) {
            self.error = Some(format!("writing to the pipe failed: {e}"));
            self.outcome = Some(Outcome::WriteFailed);
            return;
        }
        self.secret.clear();
        if self.frames == 2 {
            if let Err(e) = write_to_fd(self.fd, self.secret2.as_bytes()) {
                self.error = Some(format!("writing the new passphrase failed: {e}"));
                self.outcome = Some(Outcome::WriteFailed);
                return;
            }
            self.secret2.clear();
        }
        self.outcome = Some(Outcome::Written);
    }
}

/// 自绘口令框：只吃 `Event::Text`，不进 `TextEdit`、不挂 IME。
fn password_field(
    ui: &mut egui::Ui,
    secret: &mut Secret,
    id_salt: &str,
    want_focus: &mut bool,
) -> bool {
    let id = ui.make_persistent_id(id_salt);
    if *want_focus {
        ui.memory_mut(|m| m.request_focus(id));
        *want_focus = false;
    }
    let (rect, _) = ui.allocate_exact_size(egui::Vec2::new(240.0, 26.0), egui::Sense::hover());
    let response = ui.interact(rect, id, egui::Sense::click());
    if response.clicked() {
        ui.memory_mut(|m| m.request_focus(id));
    }
    ui.memory_mut(|m| m.interested_in_focus(id, ui.layer_id()));
    let focused = ui.memory(|m| m.has_focus(id));

    let mut submit_by_enter = false;
    if focused {
        ui.input(|i| {
            for event in &i.events {
                match event {
                    egui::Event::Text(t) => secret.push(t),
                    egui::Event::Key {
                        key: egui::Key::Backspace,
                        pressed: true,
                        ..
                    } => secret.pop(),
                    egui::Event::Key {
                        key: egui::Key::Enter,
                        pressed: true,
                        ..
                    } => submit_by_enter = true,
                    _ => {}
                }
            }
        });
    }

    let bg = if focused {
        ui.visuals().extreme_bg_color
    } else {
        ui.visuals().faint_bg_color
    };
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(4), bg);
    let stroke = if focused {
        egui::Stroke::new(1.5, ui.visuals().selection.stroke.color)
    } else {
        egui::Stroke::new(1.0, ui.visuals().widgets.inactive.bg_stroke.color)
    };
    ui.painter().rect_stroke(
        rect,
        egui::CornerRadius::same(4),
        stroke,
        egui::StrokeKind::Inside,
    );
    let (shown, color) = if secret.is_empty() {
        (
            "• Enter passphrase".to_string(),
            ui.visuals().weak_text_color(),
        )
    } else {
        ("•".repeat(secret.len()), ui.visuals().text_color())
    };
    ui.painter().text(
        rect.left_center() + egui::vec2(8.0, 0.0),
        egui::Align2::LEFT_CENTER,
        shown,
        egui::FontId::proportional(14.0),
        color,
    );

    submit_by_enter
}

/// H2 只在本进程的第一个窗口上试一次：`Once` 让重复帧不再碰系统调用。
#[cfg(windows)]
static DENY_CAPTURE: std::sync::Once = std::sync::Once::new();

/// H2：让本窗口对截图 / 录屏隐形（`WDA_EXCLUDEFROMCAPTURE`，Win10 2004+）。
///
/// Linux 没有等价能力（X11 抓屏无法被单个窗口拒绝、Wayland 有 portal 但拦不住
/// 合成器自己录），所以那条路只靠"口令框不回显、窗口不写日志"，见 docs/THREAT-MODEL.md。
///
/// 失败不致命：加固不是正确性：口令仍然只写给管道，本窗口从头到尾没显示过它。
#[cfg(windows)]
fn deny_capture(frame: &eframe::Frame) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };

    let hwnd = match frame.window_handle().map(|h| h.as_raw()) {
        Ok(RawWindowHandle::Win32(w)) => w.hwnd.get() as *mut std::ffi::c_void,
        _ => {
            eprintln!("H2: no window handle; skipping screenshot protection");
            return;
        }
    };
    #[allow(unsafe_code)]
    let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
    if ok == 0 {
        eprintln!(
            "H2: SetWindowDisplayAffinity failed (old system, or missing rights?); the window can still be captured"
        );
    }
}

impl eframe::App for UnlockApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        #[cfg(windows)]
        DENY_CAPTURE.call_once(|| deny_capture(frame));
        #[cfg(not(windows))]
        let _ = frame;
        if self.outcome.is_some() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        egui::CentralPanel::default().show(ui, |ui| self.body(ui));
    }
}

impl UnlockApp {
    fn body(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.heading(&self.title);
        ui.label(
            egui::RichText::new("the passphrase goes only to the process doing the work; this window does not keep, print, or store it").weak(),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(&self.prompt);
            let enter = password_field(ui, &mut self.secret, "unlock-pass", &mut self.want_focus);
            if enter && self.frames == 1 {
                self.submit();
            }
        });
        if self.frames == 2 {
            ui.horizontal(|ui| {
                ui.label(&self.prompt2);
                let mut no_focus = false;
                password_field(ui, &mut self.secret2, "unlock-pass2", &mut no_focus);
            });
        }
        if let Some(e) = &self.error {
            ui.label(
                egui::RichText::new(format!("✗ {e}"))
                    .color(egui::Color32::from_rgb(0xc0, 0x39, 0x2b)),
            );
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let ready = !self.secret.is_empty() && (self.frames == 1 || !self.secret2.is_empty());
            if ui
                .add_enabled(ready, egui::Button::new(&self.action))
                .clicked()
            {
                self.submit();
            }
            if ui.button("Cancel").clicked() {
                self.outcome = Some(Outcome::Cancelled);
            }
        });
        if self.outcome.is_some() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            ui.ctx().request_repaint();
        }
        if self.focus_tries < 20 && !ui.ctx().input(|i| i.focused) {
            self.focus_tries += 1;
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Focus);
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(40));
        }
    }
}

fn install_cjk_font(ctx: &egui::Context) {
    use std::sync::Arc;
    const CANDIDATES: &[&str] = &[
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "/usr/share/fonts/truetype/arphic/uming.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyhl.ttc",
        r"C:\Windows\Fonts\simsun.ttc",
    ];
    for path in CANDIDATES {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "cjk".to_string(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .insert(0, "cjk".to_string());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
    eprintln!(
        "no CJK font found; Chinese text renders as boxes (ASCII passphrases are unaffected)"
    );
}

fn gui(fd: i32, title: &str, prompt: &str, prompt2: &str, action: &str, frames: usize) -> ExitCode {
    let title_owned = title.to_string();
    let prompt_owned = prompt.to_string();
    let prompt2_owned = prompt2.to_string();
    let app = UnlockApp::new(fd, title, prompt, prompt2, action, frames);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([460.0, 190.0])
            .with_resizable(false)
            .with_title(title_owned.clone()),
        ..Default::default()
    };
    let state = std::sync::Arc::new(std::sync::Mutex::new(Outcome::Cancelled));
    let state_in = std::sync::Arc::clone(&state);
    let res = eframe::run_native(
        &title_owned,
        options,
        Box::new(move |cc| {
            install_cjk_font(&cc.egui_ctx);
            let mut a = app;
            a.prompt = prompt_owned;
            a.prompt2 = prompt2_owned;
            Ok(Box::new(OutcomeRecorder {
                inner: a,
                state: state_in,
            }))
        }),
    );
    match res {
        Ok(()) => {
            let outcome = state.lock().map(|g| *g).unwrap_or(Outcome::Cancelled);
            match outcome {
                Outcome::Written => ExitCode::SUCCESS,
                Outcome::Cancelled => ExitCode::from(3),
                Outcome::WriteFailed => ExitCode::from(4),
            }
        }
        Err(e) => {
            eprintln!("the window did not start: {e}");
            eprintln!("  without a display, use --from-stdin (scripts/CI)");
            ExitCode::from(3)
        }
    }
}

/// 把内层 app 的收尾结果记到共享状态里；`run_native` 返回后只剩它了。
struct OutcomeRecorder {
    inner: UnlockApp,
    state: std::sync::Arc<std::sync::Mutex<Outcome>>,
}

impl eframe::App for OutcomeRecorder {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.inner.ui(ui, frame);
        if let Some(o) = self.inner.outcome
            && let Ok(mut g) = self.state.lock()
        {
            *g = o;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::only_printable_ascii;

    /// H1 的落点：口令框只留 ASCII，别的字符在进门时就没掉。
    ///
    /// 这条用例是 `scripts/gui-ime-check.sh` 的对照：那个脚本证明"帧里只有 ASCII"，
    /// 这里证明"滤的是这些类别"，两边合起来才排得掉"其实什么都没滤"。
    #[test]
    fn only_ascii_survives_the_passphrase_box() {
        assert_eq!(only_printable_ascii("p@ss w0rd"), "p@ss w0rd");
        assert_eq!(only_printable_ascii("密码"), "");
        assert_eq!(only_printable_ascii("密码abc"), "abc");
        // 全角、零宽、控制字符、换行、制表符一律不留；空格留。
        assert_eq!(only_printable_ascii("ａｂｃ"), "");
        assert_eq!(only_printable_ascii("a\u{200b}b"), "ab");
        assert_eq!(only_printable_ascii("a\tb\nc\rd"), "abcd");
        assert_eq!(only_printable_ascii(" a "), " a ");
        // 组合形式（e + U+0301）留下 e，丢掉组合符——派生密钥用的只有字节。
        assert_eq!(only_printable_ascii("e\u{0301}"), "e");
    }
}
