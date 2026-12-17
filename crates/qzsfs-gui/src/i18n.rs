// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 界面语言表。
//!
//! 只有**界面自己写的字**进这张表：标签、按钮、悬停提示、状态字。
//! 命令输出、后端报错、日志正文保持英文原文（与 CLI 一致，便于和终端对照），
//! 不在这里翻译。
//!
//! 键就是中文原文：`tr(Lang::Zh, "卸载")` 返回原文，英文由 [`en`] 给出。
//! 漏翻会退回中文，`tests::every_key_is_translated` 会把它抓出来。

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lang {
    Zh,
    #[default]
    En,
}

impl Lang {
    /// 写进 `settings.json` 的标记。
    #[must_use]
    pub fn tag(self) -> &'static str {
        match self {
            Self::Zh => "zh",
            Self::En => "en",
        }
    }

    /// 认标记；认不出返回 `None`（调用方决定回退到哪个语言）。
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag.to_ascii_lowercase().as_str() {
            "zh" | "zh-cn" | "zh-hans" => Some(Self::Zh),
            "en" | "en-us" | "en-gb" => Some(Self::En),
            _ => None,
        }
    }
}

/// 跟随系统：认得出中文环境就给中文，其余一律英文。
#[must_use]
pub fn detect() -> Lang {
    if let Some(forced) = std::env::var_os("QZFILE_LANG") {
        return Lang::from_tag(&forced.to_string_lossy()).unwrap_or(Lang::En);
    }
    os_lang()
}

#[cfg(windows)]
fn os_lang() -> Lang {
    // 主语言 ID 的低 10 位是 LANGID 主语言：0x04 = 中文（简繁都算）。
    #[allow(unsafe_code)]
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    if (u32::from(id) & 0x3ff) == 0x04 {
        Lang::Zh
    } else {
        Lang::En
    }
}

#[cfg(not(windows))]
fn os_lang() -> Lang {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        let Ok(value) = std::env::var(key) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let value = value.to_ascii_lowercase();
        return if value.starts_with("zh") || value.contains("_zh") || value.contains(".zh") {
            Lang::Zh
        } else {
            Lang::En
        };
    }
    Lang::En
}

/// 取一条界面文案。
#[must_use]
pub fn tr(lang: Lang, zh: &'static str) -> &'static str {
    match lang {
        Lang::Zh => zh,
        Lang::En => en(zh),
    }
}

/// 中文原文 → 英文。表里没有的原样退回（调用方给的都是 `&'static str`）。
// 翻译表，条目数就是长度；拆成函数没有好处。
#[allow(clippy::too_many_lines)]
fn en(zh: &'static str) -> &'static str {
    match zh {
        // 外壳
        "QZSFS 管理台" => "QZSFS Console",
        "日志" => "Log",
        "清空" => "Clear",
        "新建卷" => "New volume",
        "设置" => "Settings",
        "语言" => "Language",
        "跟随系统" => "Follow system",
        "中文" => "中文",
        "取消等待" => "Stop waiting",
        "只是不再等待，后台仍会算完" => {
            "This only stops waiting; the job keeps running"
        }
        "已放弃等待" => "Gave up waiting",
        "已提权运行（root）：挂载已禁用" => {
            "Running elevated (root): mounting is disabled"
        }
        "挂载需要普通用户身份：root 挂载会让挂载点与文件属主变成 root，且本进程的防 dump 失效" => {
            "Mounting needs a normal account: as root the mountpoint and files become root-owned, and this process's dump protection stops applying"
        }
        "会话" => "session",
        "卷" => "Volumes",
        // 状态字
        "未解锁" => "Locked",
        "已解锁" => "Unlocked",
        "已解锁（journal 未清空）" => "Unlocked (journal not empty)",
        "已解锁（只读查看，未挂载）" => "Unlocked (read-only view, not mounted)",
        "已挂载" => "Mounted",
        "已挂载（外部会话）" => "Mounted (external session)",
        "未挂载" => "Not mounted",
        "开卷中" => "Opening",
        "已就绪（未挂载）" => "Ready (not mounted)",
        "已结束" => "Finished",
        "已锁定" => "Locked",
        "干净" => "clean",
        "✓ 干净" => "✓ clean",
        "✗ 有问题" => "✗ problems",
        "体检通过" => "Health check passed",
        "体检发现问题" => "Health check found problems",
        "工作线程崩溃" => "Worker thread panicked",
        "取消已受理" => "Cancel accepted",
        "已加入列表（未解锁）" => "Added to the list (locked)",
        "这个卷已经在列表里" => "This volume is already in the list",
        "正在挂载，等挂载点出现" => "Mounting; waiting for the mount point",
        "口令已改；当前挂载仍在用旧口令，卸载重挂后生效" => {
            "Passphrase changed; the current mount still uses the old one, remount to apply it"
        }
        "口令已改；旧口令不再可用，请重新解锁" => {
            "Passphrase changed; the old one no longer works, unlock again"
        }
        "公钥已导出（见下方公钥框）" => "Public key exported (see the box below)",
        "上一个动作还没跑完" => "The previous action is still running",
        // 建卷
        "64 MiB–16 TiB，4 KiB 对齐" => "64 MiB–16 TiB, 4 KiB aligned",
        "镜像路径" => "Image path",
        "标称容量" => "Nominal size",
        "例：8G / 512M / 65536K" => "e.g. 8G / 512M / 65536K",
        "卷标" => "Label",
        "建卷" => "Create",
        // 卷列表与详情
        "左边选一个卷，或先建一个。" => {
            "Pick a volume on the left, or create one first."
        }
        "还没有卷。右边可以先建一个。" => "No volumes yet. Create one on the right.",
        "先给镜像路径" => "Give an image path first",
        "打开" => "Open",
        "inode 数" => "inodes",
        "已用 / 空闲" => "used / free",
        "未清空，先 recover" => "not empty; run recover",
        "格式版本" => "Format version",
        "数据块" => "Data blocks",
        "超级块 seq" => "Superblock seq",
        "密钥槽" => "Key slots",
        "类型" => "Type",
        "KDF 参数" => "KDF parameters",
        "挂载会话" => "Mount sessions",
        "没有正在跑的挂载会话" => "No mount session is running",
        "本窗口" => "this window",
        "外部" => "external",
        "附加" => "Attach",
        // 动作
        "解锁" => "Unlock",
        "锁定" => "Lock",
        "体检" => "Health check",
        "改口令" => "Change passphrase",
        "弹小窗输口令" => "Opens a small passphrase window",
        "先输旧口令，再输新口令" => "Old passphrase first, then the new one",
        "先卸载再体检：挂载中扫到的是一份边写边变的镜像" => {
            "Unmount first: a mounted image is being written while it is scanned"
        }
        // 挂载
        "挂载点" => "Mount point",
        "挂载" => "Mount",
        "读写" => "read-write",
        "只读" => "read-only",
        "卸载" => "Unmount",
        "先落盘再断开" => "Flush to disk before detaching",
        "连不上后端，卸载要用命令行" => {
            "Cannot reach the backend; unmount from the command line"
        }
        "取消" => "Cancel",
        "让后端收手并退出" => "Tell the backend to stop and exit",
        "中止" => "Abort",
        "清掉这条记录" => "Clear this entry",
        "先卸载那个会话" => "Unmount that session first",
        "先停止并锁定 AI 会话" => "Stop and lock the AI session first",
        "添加恢复口令" => "Add recovery passphrase",
        "会弹口令小窗：先输当前口令，再输新的恢复口令；新口令能独立解锁同一卷" => {
            "Opens the passphrase window: enter the current passphrase, then a new recovery passphrase; the new one unlocks the same volume independently"
        }
        "先卸载卷或停止 AI 会话" => "Unmount the volume or stop the AI session first",
        "口令与恢复口令请分开备份；本软件无法找回丢失的口令。" => {
            "Back up the passphrase and recovery passphrase separately; this tool cannot recover a lost passphrase."
        }
        "建卷后请立即备份镜像，并添加恢复口令；丢失全部口令后数据无法恢复。" => {
            "Back up the image right after creating it and add a recovery passphrase; losing every passphrase means the data cannot be recovered."
        }
        "复制等价命令" => "Copy equivalent command",
        "挂载要再输一次口令" => "Mounting asks for the passphrase again",
        "挂载要口令" => "Mounting needs the passphrase",
        "销毁卷请用 qzsfs destroy" => "Use qzsfs destroy to destroy a volume",
        "结束会话" => "End session",
        "断开" => "Detach",
        // QZSBOX
        "QZSBOX 信封" => "QZSBOX envelopes",
        "拖入文件：卷镜像进左栏；.qzsbox 进开封与检视；.pub 进收件人公钥；其余进私钥或明文" => {
            "Drop a file: volume images go to the left column; .qzsbox to open and inspect; \
             .pub to the recipient key; anything else to the private key or the plaintext"
        }
        "输出文件已存在时覆盖" => "Overwrite existing output files",
        "不勾时遇到同名文件直接报错" => "Unchecked, an existing file is an error",
        "密钥对" => "Key pair",
        "私钥" => "Private key",
        "名字" => "Name",
        "可选" => "optional",
        "生成密钥对" => "Generate key pair",
        "先给私钥路径" => "Give a private key path first",
        "导出公钥" => "Export public key",
        "公钥" => "Public key",
        "复制" => "Copy",
        "封装" => "Seal",
        "收件人公钥" => "Recipient public key",
        "明文文件" => "Plaintext file",
        "输出胶囊" => "Output capsule",
        "公钥 / 明文 / 输出 三个都要给" => {
            "Public key, plaintext, and output are all required"
        }
        "开封" => "Open",
        "我的私钥" => "My private key",
        "胶囊" => "Capsule",
        "输出到" => "Output to",
        "私钥 / 胶囊 / 输出 三个都要给" => {
            "Private key, capsule, and output are all required"
        }
        "检视" => "Inspect",
        "读取" => "Read",
        "先给胶囊路径" => "Give a capsule path first",
        "格式" => "Format",
        "版本" => "Version",
        "分段" => "Chunks",
        "明文长度" => "Plaintext length",
        "胶囊大小" => "Capsule size",
        "收件人指纹" => "Recipient fingerprint",
        "临时公钥" => "Ephemeral public key",
        "来源" => "Origin",
        "最近一次动作" => "Last action",
        // 三态保险箱
        "Agent 态" => "Agent mode",
        "人态" => "Human mode",
        "锁态" => "Locked mode",
        "开放文件" => "open files",
        "只写目录" => "write-only dirs",
        "会话剩余" => "session left",
        "AI 开放粒度" => "AI access granularity",
        "找不到 qzsfs-agent" => "qzsfs-agent not found",
        "读取目录与策略" => "Load tree and policy",
        "会弹口令小窗；策略文件不存在时按空策略处理" => {
            "Opens the passphrase window; a missing policy file means an empty policy"
        }
        "保存策略" => "Save policy",
        "只对下一次 AI 会话生效" => "Takes effect on the next agent session",
        "校验审计链" => "Verify audit chain",
        "核对 HMAC 链与尾部锚点" => "Checks the HMAC chain and tail anchor",
        "点击「读取目录与策略」后编辑开放粒度；启动会话使用已保存的策略，首次需先保存。" => {
            "Use Load tree and policy to edit access granularity; a session uses the saved policy, so save one first on a new volume."
        }
        "目录树过大，只展示了前面一部分" => {
            "The tree is large; only the first part is shown"
        }
        "策略有未保存的修改（保存后对下一次会话生效）" => {
            "Policy has unsaved changes (saving applies to the next session)"
        }
        "继承" => "inherited",
        "只写" => "write-only",
        "未开放（继承）" => "not open (inherited)",
        "继承（跟随父级）" => "Inherit from parent",
        "（已覆盖父级）" => "(overrides parent)",
        "允许覆盖已有文件" => "Allow overwriting existing files",
        "MCP 配置片段" => "MCP configuration snippet",
        "复制 MCP 配置" => "Copy MCP config",
        "会话时长" => "Session TTL",
        "粒度" => "granularity",
        "启动 AI 会话" => "Start AI session",
        "会弹口令小窗；同一卷不能同时挂载与跑 AI 会话" => {
            "Opens the passphrase window; a volume cannot be mounted and in an AI session at once"
        }
        "停止并锁定" => "Stop and lock",
        "关闭会话记录" => "Dismiss session record",
        "剩余" => "remaining",
        "会话已结束" => "Session ended",
        "卷正以人态挂载：先卸载再启动 AI 会话" => {
            "The volume is mounted in human mode: unmount before starting an AI session"
        }
        "访问时间线" => "Access timeline",
        "只看拒绝" => "Denied only",
        "只看写入" => "Writes only",
        "按目录" => "By directory",
        "审计校验" => "Audit check",
        "暂无访问记录" => "No access events yet",
        "被拒绝" => "denied",
        "已写入" => "written",
        "已读" => "read",
        "开放未访问" => "open, untouched",
        "未开放" => "not open",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 表里没有的键会原样退回中文；把界面文件里 `tr(lang, "…")` 的字面量全捞出来对一遍。
    #[test]
    fn every_key_is_translated() {
        let sources = [
            include_str!("ui/shell.rs"),
            include_str!("ui/mod.rs"),
            include_str!("ui/panels/create.rs"),
            include_str!("ui/panels/agent.rs"),
            include_str!("ui/panels/mount.rs"),
            include_str!("ui/panels/volume.rs"),
            include_str!("ui/panels/qzsbox.rs"),
            include_str!("ui/jobs.rs"),
            include_str!("state.rs"),
        ];
        let mut missing = Vec::new();
        for src in sources {
            for chunk in src.split("tr(lang, \"").skip(1) {
                let Some(end) = chunk.find('"') else {
                    continue;
                };
                let key = &chunk[..end];
                if en(key) == key {
                    missing.push(key.to_string());
                }
            }
        }
        assert!(missing.is_empty(), "no English for: {missing:?}");
    }

    #[test]
    fn tags_round_trip() {
        for lang in [Lang::Zh, Lang::En] {
            assert_eq!(Lang::from_tag(lang.tag()), Some(lang));
        }
        assert_eq!(Lang::from_tag("fr"), None);
    }
}
