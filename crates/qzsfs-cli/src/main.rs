//! qzsfs 可执行：create/mount/status/unmount/info/doctor/passwd/fsck/bench/recover/rekey/lease break/destroy
//!
//! 阶段 0 骨架：参数面在阶段 5 落地，先保持可编译。

fn main() {
    // 本阶段不输出任何内容：CLI 的每一条命令都要先有 core 的判定路径，
    // 先写界面再写判定是本项目明令禁止的顺序（docs/开工计划.md §0 判据 C）。
}
