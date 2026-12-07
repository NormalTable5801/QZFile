//! `qzsfs-gui` 入口。默认不编 GUI（铁律 5）：没有 `gui` feature 时只报一句就退。
//!
//! 编译窗口：`cargo run -p qzsfs-gui --features gui`。

#[cfg(feature = "gui")]
fn main() -> eframe::Result {
    // 可选参数：启动时就打开一个卷（文件管理器"用 QZSFS 打开"、或调试时少点两下）
    let initial = std::env::args().nth(1);
    ui::run(initial)
}

#[cfg(not(feature = "gui"))]
fn main() {
    eprintln!("这个二进制没有编译 GUI：加 `--features gui` 重编");
    eprintln!("  cargo run -p qzsfs-gui --features gui");
    std::process::exit(2);
}

#[cfg(feature = "gui")]
mod ui;
