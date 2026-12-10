// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 帮助文本。语义只有一条：**没实现的命令要写明"不假装"**，
//! 免得使用者把"退出码 9"当成偶发故障重试。

pub(crate) fn print() {
    println!(
        "Usage:
  qzsfs create <image> [--size 8G] [--label NAME] [--force] [--passphrase-file FILE | --passphrase-fd N]
      Create an empty volume; --size 64M-16T (base 1024, 4 KiB aligned); add --force if it exists
  qzsfs passwd <image> [--passphrase-file OLD] [--new-passphrase-file NEW]
      Change the passphrase: only the matching slot changes, volume data is not re-encrypted (same DEK)
      Both frames can share one fd: --passphrase-fd 3 --new-passphrase-fd 3
      (old frame first, then new frame, on the same fd; the GUI helper works this way)
  qzsfs destroy <image> --yes [--passphrase-file FILE]
      Zero every key slot; the data cannot be recovered
  qzsfs mount <image> [mount-point] [--rw] [--passphrase-file FILE]
      Foreground mount (hands off to qzsfs-fuse / qzsfs-winfsp); without a mount point it uses a temp directory
      Ctrl-C is cleaned up by the backend (same as unmount); the parent only waits for it to exit
  qzsfs unmount <mount-point>
  qzsfs status
      List QZSFS volumes mounted in the kernel (no control channel; mount point / source / rw only)
  qzsfs doctor <image> [--passphrase-file FILE]
      Read-only health check: plain header / layout / slots / journal / fsck; exit code 6 on blockers
  qzsfs bench [--size 256M] [--file 32M] [--ops 200] [--dir DIR]
      Run three benchmark groups on its own temporary volume (deleted afterwards; your data is untouched)
  qzsfs info <image> [--passphrase-file FILE]
  qzsfs ls   <image> [path] [-l] [--passphrase-file FILE]
  qzsfs cat  <image> <path> [--passphrase-file FILE]
  qzsfs stat <image> <path> [--passphrase-file FILE]
  qzsfs recover <image> [--passphrase-file FILE]  replay the journal (run this on a dirty volume first)
  qzsfs fsck <image> [--passphrase-file FILE]     read-only scan; exit code 6 if problems are found
  qzsfs put  <image> <path-in-volume> <local-file> [--passphrase-file FILE]   create a new file (never overwrites)
  qzsfs mkdir    <image> <path> [--passphrase-file FILE]
  qzsfs rm       <image> <path> [--passphrase-file FILE]             delete a file
  qzsfs rmdir    <image> <path> [--passphrase-file FILE]             delete an empty directory
  qzsfs mv       <image> <from> <to> [--passphrase-file FILE]        rename / move a file
  qzsfs truncate <image> <path> <bytes> [--passphrase-file FILE]
  qzsfs version | help

The passphrase can also come from QZSFS_PASSPHRASE (no --passphrase argument, so it stays out of ps and shell history).

Not implemented, refused explicitly: rekey / lease break / fsck -y / cancel"
    );
}
