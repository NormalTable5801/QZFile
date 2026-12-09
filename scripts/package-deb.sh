#!/bin/sh
# 打一个 .deb：直接用 dpkg-deb 拼目录，不引 cargo-deb（少一条依赖、少一次 review）。
#
# 用法：
#   scripts/package-deb.sh [--release] [--out 目录]
#
# 为什么不用 cargo-deb / cargo-about：本项目只用它装自己的机器，
# 控制文件五项、体积一屏能看完；多一个工具就多一份"版本对不上"的风险。
#
# 产物：<out>/qzfile_<版本>_<架构>.deb，内含
#   /usr/bin/{qzsfs,qzsbox,qzsfs-unlock,qzsfs-fuse,qzsfs-gui,mini-mkfs}
#   /usr/share/doc/qzfile/{README.md,copyright}
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
profile=debug
out="$root/target/deb"

while [ $# -gt 0 ]; do
    case "$1" in
        --release) profile=release ;;
        --out) out=$2; shift ;;
        *) echo "未知参数 $1" >&2; exit 1 ;;
    esac
    shift
done

version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
[ -n "$version" ] || { echo "读不到 workspace 版本" >&2; exit 1; }
arch=$(dpkg --print-architecture)

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/qzfile"

echo "== 编译（profile=$profile）"
if [ "$profile" = release ]; then
    cargo build --release --manifest-path "$root/Cargo.toml" \
        -p qzsfs-cli -p qzsbox-cli -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
    cargo build --release --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
    bindir="$root/target/release"
else
    cargo build --manifest-path "$root/Cargo.toml" \
        -p qzsfs-cli -p qzsbox-cli -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
    cargo build --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
    bindir="$root/target/debug"
fi

# crate 名 ≠ bin 名：这几个必须一一对上（见 docs/KICKOFF-PLAN §6.2）
for pair in qzsfs-cli:qzsfs qzsbox-cli:qzsbox qzsfs-unlock:qzsfs-unlock \
            qzsfs-fuse:qzsfs-fuse qzsfs-gui:qzsfs-gui qzsfs-mkfs:mini-mkfs; do
    src=${pair%%:*}; bin=${pair##*:}
    [ -x "$bindir/$bin" ] || { echo "缺二进制 $bindir/$bin" >&2; exit 1; }
    install -m 0755 "$bindir/$bin" "$stage/usr/bin/$bin"
done

# `fuser` crate 直接跟 /dev/fuse 说话，不链 libfuse：运行时只需要
# fusermount3（fuse3 包）。这里要是写了 libfuse3-3，装到干净机器上会白拉一个库。

# GUI 二进制在"没编 gui feature"时是个桩：装机前拦一下，别把桩发出去
if grep -q "没有编译 GUI" "$stage/usr/bin/qzsfs-gui" 2>/dev/null; then
    echo "$stage/usr/bin/qzsfs-gui 是占位桩（忘了 --features gui）" >&2
    exit 1
fi

install -m 0644 "$root/README.md" "$stage/usr/share/doc/qzfile/README.md"

cat > "$stage/usr/share/doc/qzfile/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: qzfile

Files: *
Copyright: 2026 QZFile author
License: GPL-3.0-or-later
 本项目以 GPL-3.0-or-later 发布；随包分发的二进制整体按 GPL-3.0 处理（静态链入
 winfsp/winfsp-sys 两个 GPL-3.0 crate，见仓库 THIRD-PARTY-NOTICES.md §1.1）。
 On Debian systems the full text of the GPL-3.0 can be found in
 /usr/share/common-licenses/GPL-3.
EOF

installed=$(du -sk "$stage/usr" | cut -f1)
cat > "$stage/DEBIAN/control" <<EOF
Package: qzfile
Version: $version
Architecture: $arch
Maintainer: QZFile <noreply@localhost>
Installed-Size: $installed
Depends: libc6 (>= 2.35), fuse3
Suggests: libfuse3-3
Section: utils
Priority: optional
Description: QZSFS encrypted volumes and QZSBOX public-key envelopes
 QZSFS: 单文件加密卷，FUSE3 挂载（qzsfs / qzsfs-fuse / mini-mkfs）。
 QZSBOX: 公钥信封（qzsbox）。GUI（qzsfs-gui）与口令小窗（qzsfs-unlock）
 一起装；GUI 自己不接触口令，口令只经 socketpair 从 qzsfs-unlock 流向 CLI。
EOF

mkdir -p "$out"
deb="$out/qzfile_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$deb" >/dev/null
echo "== 产物：$deb"
dpkg-deb --info "$deb" | sed -n '1,12p'
