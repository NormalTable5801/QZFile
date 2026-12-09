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

// 平台范围：Windows / Linux。第三种目标在这里红，而不是走 Windows 分支的语义。
#[cfg(not(any(target_os = "linux", windows)))]
compile_error!("QZFile 只支持 Windows 与 Linux（docs/DUAL-PLATFORM.md §1）");

use std::io::{Read, Write};

// 用 eframe 再导出的 egui，保证和窗口框架同一版本（不额外声明 egui 依赖）。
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
    // fd 1 直接写标准输出：调用方塞的是匿名管道（Unix `pipe(2)` / Windows `CreatePipe`），
    // 两个平台的 std 都把标准句柄接在它上面。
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
            .map_err(|e| format!("打不开 {path}：{e}"))?;
        qzsfs_format::pass_frame::write_frame(&mut f, pass).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        let _ = pass;
        Err(format!(
            "--fd={fd}：Windows 上只支持 1（stdout）：GUI 递过来的写端就是 stdout"
        ))
    }
}

/// 命令行参数。`fd` 没给就是参数错误，所以在解析阶段就要定下来。
struct Cli {
    fd: i32,
    from_stdin: bool,
    title: String,
    prompt: String,
    action: String,
    frames: usize,
}

/// 取 `<flag> <value>` 里的值；缺值报错文案带上 flag 名。
fn value_of(args: &[String], i: usize, flag: &str) -> Result<String, String> {
    args.get(i + 1)
        .cloned()
        .ok_or_else(|| format!("{flag} 缺值"))
}

fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut fd: Option<i32> = None;
    let mut from_stdin = false;
    let mut title = "解锁".to_string();
    let mut prompt = "口令（ASCII）".to_string();
    // 按钮与提示里的动词。挂载解锁是"解锁"，QZSBOX 的动作则各不相同
    // （生成密钥 / 导出公钥 / 开封）同一个窗口，话要说对。
    let mut action = "解锁".to_string();
    // 1 = 只要一段口令（解锁 / 生成密钥 / 开封）；2 = 要两段（改口令：旧 + 新）。
    // 两段都写进同一个 fd，按"旧帧、新帧"顺序，CLI 侧就是这么读的。
    let mut frames = 1usize;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(rest) = a.strip_prefix("--fd=") {
            fd = Some(match rest.parse::<i32>() {
                Ok(n) if n >= 0 => n,
                _ => return Err(format!("--fd=<n> 要一个非负整数 fd，而不是 {rest:?}")),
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
                    _ => return Err("--frames 只接受 1 或 2".to_string()),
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
            _ => {
                return Err(format!(
                    "未知参数 {a}\n用法：qzsfs-unlock --fd=<n> [--title 标题] [--prompt 提示语] [--action 动词] [--frames 1|2]\n      qzsfs-unlock --fd=<n> --from-stdin    （脚本/CI：口令读 stdin）"
                ));
            }
        }
    }

    let Some(fd) = fd else {
        return Err(
            "要 --fd=<n>：这个二进制只会把口令写到继承来的管道里，不会打印、不会落盘".to_string(),
        );
    };
    Ok(Cli {
        fd,
        from_stdin,
        title,
        prompt,
        action,
        frames,
    })
}

/// 脚本 / CI 路径：不建窗口，从 stdin 读一行。GUI 不走这里。
fn run_stdin(fd: i32) -> ExitCode {
    let mut raw = Zeroizing::new(String::new());
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        eprintln!("读 stdin 失败：{e}");
        return ExitCode::from(3);
    }
    let pass = Zeroizing::new(only_printable_ascii(raw.trim_end_matches(['\r', '\n'])));
    if pass.is_empty() {
        return ExitCode::from(3);
    }
    match write_to_fd(fd, pass.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("写口令管道失败：{e}");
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
    gui(cli.fd, &cli.title, &cli.prompt, &cli.action, cli.frames)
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
    fn new(fd: i32, title: &str, prompt: &str, action: &str, frames: usize) -> Self {
        Self {
            fd,
            title: title.to_string(),
            prompt: prompt.to_string(),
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
            self.error = Some("口令不能为空".to_string());
            return;
        }
        if self.frames == 2 && self.secret2.is_empty() {
            self.error = Some("新口令不能为空".to_string());
            return;
        }
        // 先写旧帧；两段时紧接着写新帧。两帧走同一个 fd，顺序就是写入顺序。
        if let Err(e) = write_to_fd(self.fd, self.secret.as_bytes()) {
            // 对端已退出（mount / passwd 先崩）：写不进去就是写不进去，不能显示"成功"。
            self.error = Some(format!("写管道失败：{e}"));
            self.outcome = Some(Outcome::WriteFailed);
            return;
        }
        self.secret.clear();
        if self.frames == 2 {
            if let Err(e) = write_to_fd(self.fd, self.secret2.as_bytes()) {
                self.error = Some(format!("写新口令失败：{e}"));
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
    // 焦点必须用**这个控件自己的 id** 去要。上一版是在 App 的根 `ui` 上
    // `make_persistent_id("unlock-pass")`，那算出来是另一个 id（子 ui 的 id 不同），
    // 结果"系统焦点抢到了、egui 焦点没落到框上"，敲字全被丢掉。
    if *want_focus {
        ui.memory_mut(|m| m.request_focus(id));
        *want_focus = false;
    }
    let (rect, _) = ui.allocate_exact_size(egui::Vec2::new(240.0, 26.0), egui::Sense::hover());
    let response = ui.interact(rect, id, egui::Sense::click());
    if response.clicked() {
        ui.memory_mut(|m| m.request_focus(id));
    }
    // egui 的"死手开关"：帧内必须登记兴趣，否则帧尾被剥夺焦点。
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
        ("• 输入口令".to_string(), ui.visuals().weak_text_color())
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
            eprintln!("H2：拿不到窗口句柄，跳过防截屏");
            return;
        }
    };
    // 这个 API 没有安全封装（windows-sys 是纯 FFI 绑定）。
    #[allow(unsafe_code)]
    let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
    if ok == 0 {
        eprintln!("H2：SetWindowDisplayAffinity 失败（旧系统或缺权限？），窗口仍可被截屏");
    }
}

impl eframe::App for UnlockApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        // H2：只试一次，失败也不拦着用户输口令（防截屏是加固，不是正确性）。
        #[cfg(windows)]
        DENY_CAPTURE.call_once(|| deny_capture(frame));
        // Linux 没有等价的防截屏 API（docs/THREAT-MODEL.md §6 第 4 条），
        // 这条 `let _` 是为了在 Linux 上把"我知道它没用、也不打算假装用了"写进代码，
        // 而不是靠 `#[allow(unused_variables)]` 把它藏起来。
        #[cfg(not(windows))]
        let _ = frame;
        if self.outcome.is_some() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        ui.add_space(6.0);
        ui.heading(&self.title);
        ui.label(
            egui::RichText::new("这个口令只写给干活的进程，本窗口不保存、不打印、不落盘").weak(),
        );
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(&self.prompt);
            let enter = password_field(ui, &mut self.secret, "unlock-pass", &mut self.want_focus);
            // 两段时第一框回车不提交：第二段还没填，提交只会写半帧就失败。
            if enter && self.frames == 1 {
                self.submit();
            }
        });
        if self.frames == 2 {
            ui.horizontal(|ui| {
                ui.label("新口令");
                // 第二个框不复用 `want_focus`：焦点留给旧口令框，新口令框点一下即可。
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
            if ui.button("取消").clicked() {
                self.outcome = Some(Outcome::Cancelled);
            }
        });
        if self.outcome.is_some() {
            // 收尾就在这一帧发出去，并且**自己排下一帧**：egui 只在有输入时才重绘，
            // 少这一句窗口会一直挂在屏幕上，直到别的事件把它叫醒（Xvfb 上实测 8 s）。
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            ui.ctx().request_repaint();
        }
        // 系统键盘焦点另外抢，而且要抢几帧：首帧窗口可能还没被窗口管理器映射出来，
        // 早发的那次 `Focus` 会被丢掉。抢不到的用户就会把口令打进主窗口的输入框里
        // （Xvfb 上实测过一次：明文落在"镜像路径"那栏）。H4 要挡的正是这种事。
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
    // 先 Linux 发行版常见路径，再 Windows 自带字体（G2：Windows 上不给会变方块）。
    // 单 face 的 .ttf 排在 .ttc 前面：ttc 是字体集合，解析器只取第 0 个 face，
    // 取错了就是"中文全变方块"或"字宽全错"，能避开就避开。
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
    eprintln!("没找到 CJK 字体，中文会显示为方块（不影响 ASCII 口令）");
}

fn gui(fd: i32, title: &str, prompt: &str, action: &str, frames: usize) -> ExitCode {
    let title_owned = title.to_string();
    let prompt_owned = prompt.to_string();
    let app = UnlockApp::new(fd, title, prompt, action, frames);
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
            eprintln!("窗口起不来：{e}");
            eprintln!("  无显示器时用 --from-stdin（脚本/CI 路径）");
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
