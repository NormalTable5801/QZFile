// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 QZFile contributors

//! 帮助文本。语义只有一条：**没实现的命令要写明"不假装"**，
//! 免得使用者把"退出码 9"当成偶发故障重试。

pub(crate) fn print() {
    println!(
        "用法：
  qzsfs create <镜像> [--size 8G] [--label 名字] [--force] [--passphrase-file 文件 | --passphrase-fd N]
      建空卷；--size 64M–16T（1024 进制、4 KiB 对齐），已存在要 --force
  qzsfs passwd <镜像> [--passphrase-file 旧] [--new-passphrase-file 新]
      改密：只换命中的那个槽，卷内数据不重新加密（同一把 DEK）
      也可两段都走一个 fd：--passphrase-fd 3 --new-passphrase-fd 3
      （同一 fd 上按先旧帧、后新帧的顺序读，GUI 的 helper 就是这么写的）
  qzsfs destroy <镜像> --yes [--passphrase-file 文件]
      清空全部密钥槽，数据不可恢复
  qzsfs mount <镜像> [挂载点] [--rw] [--passphrase-file 文件]
      前台挂载（转交 qzsfs-fuse / qzsfs-winfsp）；不写挂载点就挂到临时目录
      Ctrl-C 由后端收尾（等同 unmount），父进程只等它退出
  qzsfs unmount <挂载点>
  qzsfs status
      报内核里挂着的 QZSFS 卷（无控制通道，只报挂载点/源/读写）
  qzsfs doctor <镜像> [--passphrase-file 文件]
      只读体检：明文头 / 布局 / 槽 / journal / fsck，有阻断项退出码 6
  qzsfs bench [--size 256M] [--file 32M] [--ops 200] [--dir 目录]
      在自己的临时卷上跑三组基准（跑完删卷，不碰你的数据）
  qzsfs info <镜像> [--passphrase-file 文件]
  qzsfs ls   <镜像> [路径] [-l] [--passphrase-file 文件]
  qzsfs cat  <镜像> <路径> [--passphrase-file 文件]
  qzsfs stat <镜像> <路径> [--passphrase-file 文件]
  qzsfs recover <镜像> [--passphrase-file 文件]  重放 journal（脏卷先跑这个）
  qzsfs fsck <镜像> [--passphrase-file 文件]     只读扫描，有问题退出码 6
  qzsfs put  <镜像> <卷内路径> <本地文件> [--passphrase-file 文件]   建新文件（不覆盖）
  qzsfs mkdir    <镜像> <路径> [--passphrase-file 文件]
  qzsfs rm       <镜像> <路径> [--passphrase-file 文件]             删文件
  qzsfs rmdir    <镜像> <路径> [--passphrase-file 文件]             删空目录
  qzsfs mv       <镜像> <源> <目标> [--passphrase-file 文件]         改名/移动文件
  qzsfs truncate <镜像> <路径> <字节数> [--passphrase-file 文件]
  qzsfs version | help

口令也可以放环境变量 QZSFS_PASSPHRASE（不设口令参数，免得进 ps 与历史）。

未实现、会明确拒绝（不假装）：rekey / lease break / fsck -y / cancel"
    );
}
