// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 测试夹具：临时镜像的创建与回收。
//!
//! 要解决的是一个具体的、每天都在发生的事：测试用
//! `std::fs::remove_dir_all(...).ok()` 收尾，而 Windows 上这一步**必然失败**——
//! `Volume` 还持有镜像文件的句柄，Rust 的 `File::open` 又不带 `FILE_SHARE_DELETE`，
//! 于是 `ERROR_SHARING_VIOLATION (32)`，然后被 `.ok()` 吞掉。结果是每跑一次
//! `cargo test`，`%TEMP%` 里就多一批镜像，8 GiB 的那种一次就是 8.2 GB。
//!
//! 这里的做法只有两条：
//!
//! 1. **把删除交给 `Drop`**。守卫在 `Volume` 之前声明，Rust 反向析构保证
//!    "先关句柄、再删目录"。
//! 2. **删不掉要出声**。重试三次（等 Defender 松手），仍失败就打印路径，
//!    让人知道有个目录要手动清，而不是假装干净。

#![allow(clippy::expect_used, clippy::panic)]
// 说明：本 crate 只被 `#[cfg(test)]` 与 `tests/` 使用。夹具建不出来就该炸，
// 在这里做错误恢复只会把问题推到更远的地方。

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

/// 超过这个岁数的旧目录，在下一个测试进程启动时清掉。
const PRUNE_AGE: Duration = Duration::from_secs(6 * 60 * 60);

/// 临时目录的根。取值顺序：`QZ_SCRATCH_DIR` > `CARGO_TARGET_DIR/scratch` >
/// 仓库自己的 `target/scratch`。
///
/// 默认不放系统临时目录：`%TEMP%` 在 C 盘，而 `target/` 本来就在构建盘上，
/// 且已被 `.gitignore` 忽略。把测试产物和构建产物放在同一块盘，
/// 至少不会在系统盘上悄悄长到几十 G。
#[must_use]
pub fn scratch_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("QZ_SCRATCH_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(dir).join("scratch");
    }
    // CARGO_MANIFEST_DIR = <workspace>/crates/qzsfs-testkit
    //
    // 这里带 `..`，打印出来会是 `crates/qzsfs-testkit/../../target/scratch`，
    // 排查时看不出到底是哪块盘。能归一化就归一化（目录还没建时 canonicalize
    // 会失败，那时保留原样，Create 之后再算）。
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/scratch");
    root.canonicalize().unwrap_or(root)
}

/// 这个目录所在的文件系统会不会在 `set_len` 之后留洞（稀疏）。
///
/// 只有 unix 上答得准。NTFS 的默认行为就是"加长即全分配"，
/// 但 `FSCTL_SET_SPARSE` 能把它变成稀疏，所以在 Windows 上恒返回 `true`
/// ——意思是"可以试"，不是"已经是"。
///
/// 用途：把"宿主不给洞"和"我们没设稀疏"分开。前者在本机无从验证，
/// 后者是真缺陷。混在一起会让一堆用例在网盘 / SMB 上红得毫无信息量
/// （docs/DISK-USAGE.md）。
///
/// 探针只用标准库，不依赖 `qzsfs-device`：那个 crate 反过来 dev-depend 本 crate。
pub fn keeps_holes(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let probe = dir.join("qzsfs-hole-probe.bin");
        let verdict = (|| -> std::io::Result<bool> {
            let f = std::fs::File::create(&probe)?;
            f.set_len(64 << 20)?;
            // 64 MiB 全分配是 131 072 块；留洞时应是 0。
            Ok(f.metadata()?.blocks() * 512 < (32 << 20))
        })();
        let _ = std::fs::remove_file(&probe);
        // 探针本身建不出来时按"可以试"处理：让真正的断言去说话。
        verdict.unwrap_or(true)
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        true
    }
}

/// 一次测试的临时目录：`Drop` 时整目录删除。
///
/// 两种形态：
/// - [`Scratch::dir`]：`Deref` 指向目录，适合"一次用多个文件"的用例；
/// - [`Scratch::file`]：`Deref` 指向目录里的一个文件，适合"一个镜像"的用例。
///
/// **不要**把临时值直接 `.join(...)`，那会在语句结束就删掉目录：
/// ```ignore
/// let path = scratch(tag).join("vol.img");   // 错：守卫立刻析构
/// let s = scratch(tag);                      // 对
/// let path = s.join("vol.img");
/// ```
#[derive(Debug)]
pub struct Scratch {
    dir: PathBuf,
    path: PathBuf,
}

impl Scratch {
    /// 目录形态：`Deref` 指向临时目录本身。
    #[must_use]
    pub fn dir(tag: &str) -> Self {
        let dir = make_dir(tag);
        Self {
            path: dir.clone(),
            dir,
        }
    }

    /// 短路径形态：目录落在系统临时目录（`/tmp/qzsfs-test-...`）。
    ///
    /// 专门给**绑 AF_UNIX socket** 的用例：`sun_path` 只有 108 字节
    /// （macOS 104），仓库检出路径一深，`target/scratch/...` 下的 socket
    /// 路径就顶过上限，报 `path must be shorter than SUN_LEN`。那条红
    /// 只跟"仓库放在哪"有关 —— 同一个提交换台机器结果相反，最没有信息量。
    ///
    /// 不默认这么放：那条"临时目录跟构建产物同盘"的纪律针对的是几 GiB
    /// 的镜像，而 socket 只有几十字节，放系统临时目录没有磁盘问题。
    /// 镜像照旧用 [`Scratch::dir`] / [`Scratch::file`]。
    #[cfg(unix)]
    #[must_use]
    pub fn short_dir(tag: &str) -> Self {
        let dir = make_dir_short(tag);
        Self {
            path: dir.clone(),
            dir,
        }
    }

    /// 文件形态：`Deref` 指向 `<临时目录>/<file_name>`。
    #[must_use]
    pub fn file(tag: &str, file_name: &str) -> Self {
        let dir = make_dir(tag);
        let path = dir.join(file_name);
        Self { path, dir }
    }

    /// 临时目录。想在同一次测试里放第二个文件时用它。
    #[must_use]
    pub fn dir_path(&self) -> &Path {
        &self.dir
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if std::env::var_os("QZ_KEEP_SCRATCH").is_some() {
            eprintln!("保留现场（QZ_KEEP_SCRATCH=1）：{}", self.dir.display());
            return;
        }
        if let Err(err) = remove_dir_with_retry(&self.dir) {
            // 不 panic：测试可能正是因为这个在往下走，再炸一次会盖掉真实原因。
            eprintln!(
                "临时目录删不掉：{}（{err}）——需要手动清理",
                self.dir.display()
            );
        }
    }
}

fn make_dir(tag: &str) -> PathBuf {
    make_dir_in(&scratch_root(), tag)
}

/// 短路径形态用的目录：落在系统临时目录，不跟构建产物同盘。
///
/// 只服务 [`Scratch::short_dir`]：那条路是给绑 AF_UNIX socket 的用例留的。
#[cfg(unix)]
fn make_dir_short(tag: &str) -> PathBuf {
    make_dir_in(&std::env::temp_dir(), tag)
}

fn make_dir_in(root: &Path, tag: &str) -> PathBuf {
    prune_once();
    let dir = root.join(format!("qzsfs-test-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("创建临时目录失败");
    dir
}

/// 每个进程只扫一次：清掉上一个进程留下的旧目录（崩溃、Ctrl-C、被杀都算）。
///
/// 只删 `qzsfs-` 前缀且超过 6 小时的目录，避免踩到正在跑的测试。
fn prune_once() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let root = scratch_root();
        let Ok(entries) = std::fs::read_dir(&root) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if !name.starts_with("qzsfs-") {
                continue;
            }
            let stale = meta
                .modified()
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > PRUNE_AGE);
            if stale {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    });
}

/// Windows 上杀毒软件会短暂持有刚写完的文件；直接删会拿到共享冲突，等一下再试。
fn remove_dir_with_retry(dir: &Path) -> std::io::Result<()> {
    let mut last: Option<std::io::Error> = None;
    for pause in [0u64, 50, 200, 500] {
        if pause > 0 {
            std::thread::sleep(Duration::from_millis(pause));
        }
        match std::fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            // 已经不在了就是成功。
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => last = Some(err),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("未知原因")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::Scratch;

    #[test]
    fn drop_removes_the_whole_directory() {
        let dir = {
            let s = Scratch::file("drop", "vol.img");
            std::fs::write(&*s, b"x").unwrap();
            s.dir_path().to_path_buf()
        };
        assert!(!dir.exists(), "守卫没有删掉目录");
    }
}
