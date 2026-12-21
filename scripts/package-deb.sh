#!/bin/sh
# 打一个 .deb：直接用 dpkg-deb 拼目录，不引 cargo-deb（少一条依赖、少一次 review）。
#
# 用法：
#   scripts/package-deb.sh [--release] [--out 目录]
#
# 产物：<out>/qzfile_<版本>_<架构>.deb，内含
#   /usr/bin/{qzsfs,qzsbox,qzsfs-agent,qzsfs-unlock,qzsfs-fuse,qzsfs-gui,mini-mkfs}
#   /usr/share/applications/qzfile.desktop + hicolor 图标
#   /usr/share/doc/qzfile/{README.md,LICENSE,THIRD-PARTY-NOTICES.md,LICENSES/,changelog.gz,copyright}
#
# 打包约束：
#   1. 在 ubuntu:22.04 容器里打。Arch 上编的二进制在 22.04 跑不起来，而
#      Depends 里的 libc6 下限按**打包机**的 glibc 算。
#   2. 只认 amd64（ARM / macOS 不在平台范围内，docs/DEPENDENCIES.md §2）。
#   3. GUI 必须带 --features gui，不带时 qzsfs-gui 是约 129 KB 的桩，按体积判。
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
if [ "$arch" != amd64 ]; then
    echo "只在 amd64 上打包，当前是 $arch（ARM 不在平台范围内）" >&2
    exit 1
fi
glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}')
[ -n "$glibc" ] || glibc=2.35
case "$glibc" in
    2.3[5-9] | 2.[4-9]*) ;;
    *) echo "打包机 glibc $glibc 低于 2.35：产物跑不了 ubuntu:22.04" >&2; exit 1 ;;
esac
[ "$glibc" = 2.35 ] || echo "注意：打包机 glibc 是 $glibc，Depends 会写成 libc6 (>= $glibc)，22.04 上装不了"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
# dpkg-deb 对 DEBIAN 与根目录的权限有要求（700 会报 bad permissions）。
chmod 0755 "$stage"
mkdir -p "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/qzfile"

echo "== 编译（profile=$profile）"
if [ "$profile" = release ]; then
    cargo build --release --locked --manifest-path "$root/Cargo.toml" \
        -p qzsfs-cli -p qzsbox-cli -p qzsfs-agent -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
    cargo build --release --locked --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
    bindir="$root/target/release"
else
    cargo build --locked --manifest-path "$root/Cargo.toml" \
        -p qzsfs-cli -p qzsbox-cli -p qzsfs-agent -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
    cargo build --locked --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
    bindir="$root/target/debug"
fi

# crate 名 ≠ bin 名：这几个必须一一对上
for pair in qzsfs-cli:qzsfs qzsbox-cli:qzsbox qzsfs-agent:qzsfs-agent qzsfs-unlock:qzsfs-unlock \
            qzsfs-fuse:qzsfs-fuse qzsfs-gui:qzsfs-gui qzsfs-mkfs:mini-mkfs; do
    src=${pair%%:*}; bin=${pair##*:}
    [ -x "$bindir/$bin" ] || { echo "缺二进制 $bindir/$bin" >&2; exit 1; }
    install -m 0755 "$bindir/$bin" "$stage/usr/bin/$bin"
done

# release profile 带 debuginfo（还带着打包机的源码路径）：装包前剥掉，deb 38 MB → 约 8 MB。
if command -v strip >/dev/null 2>&1; then
    strip --strip-unneeded "$stage"/usr/bin/*
fi

# `fuser` crate 直接跟 /dev/fuse 说话，不链 libfuse：运行时只需要
# fusermount3（fuse3 包）。这里要是写了 libfuse3-3，装到干净机器上会白拉一个库。

# GUI 二进制在"没编 gui feature"时是个桩：装机前拦一下，别把桩发出去。
gui_bytes=$(wc -c < "$stage/usr/bin/qzsfs-gui")
if [ "$gui_bytes" -lt 1048576 ]; then
    echo "$stage/usr/bin/qzsfs-gui 只有 $gui_bytes 字节，是占位桩（忘了 --features gui）" >&2
    exit 1
fi

# 桌面入口与图标：没有这两样，装了 GUI 也不会出现在应用菜单里。
install -d "$stage/usr/share/applications" "$stage/usr/share/icons/hicolor/scalable/apps"
install -m 0644 "$root/packaging/qzfile.desktop" "$stage/usr/share/applications/qzfile.desktop"
install -m 0644 "$root/packaging/qzfile.svg" \
    "$stage/usr/share/icons/hicolor/scalable/apps/qzfile.svg"

# 文档目录要装全：GUI 里嵌了四个字体，它们的许可要求随二进制一起分发；
# LICENSE 与 THIRD-PARTY-NOTICES 是 GPL 分发义务。
doc="$stage/usr/share/doc/qzfile"
install -m 0644 "$root/README.md" "$doc/README.md"
install -m 0644 "$root/LICENSE" "$doc/LICENSE"
install -m 0644 "$root/THIRD-PARTY-NOTICES.md" "$doc/THIRD-PARTY-NOTICES.md"
cp -R "$root/LICENSES" "$doc/LICENSES"
gzip -9n -c "$root/CHANGELOG.md" > "$doc/changelog.gz"

cat > "$doc/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: qzfile
Source: https://github.com/NormalTable5801/QZFile

Files: *
Copyright: 2026 QZFile contributors
License: GPL-3.0-or-later
 This project is released under GPL-3.0-or-later; the full text is in
 /usr/share/doc/qzfile/LICENSE and, on Debian systems, in
 /usr/share/common-licenses/GPL-3.
 .
 The Linux artifacts do not link the winfsp crates (that obligation is
 Windows-only, see THIRD-PARTY-NOTICES.md §1.1).

Files: LICENSES/*
Copyright: the font authors, see each file
License: MIT, OFL-1.1, Ubuntu-font-1.0
 These four fonts are embedded in the GUI binary; their license texts are
 shipped verbatim in /usr/share/doc/qzfile/LICENSES/.
EOF

# md5sums：dpkg 的完整性清单，路径相对包根。
(cd "$stage" && find usr -type f -print0 | sort -z | xargs -0 md5sum) > "$stage/DEBIAN/md5sums"

installed=$(du -sk "$stage/usr" | cut -f1)
cat > "$stage/DEBIAN/control" <<EOF
Package: qzfile
Version: $version
Architecture: $arch
Maintainer: QZFile contributors <61955835+NormalTable5801@users.noreply.github.com>
Installed-Size: $installed
Depends: libc6 (>= $glibc), fuse3
Recommends: fonts-noto-cjk, libgl1
Suggests: libfuse3-3
Section: utils
Priority: optional
Homepage: https://github.com/NormalTable5801/QZFile
Description: encrypted single-file volumes (QZSFS) and public-key envelopes (QZSBOX)
 QZSFS: a single-file encrypted volume mounted through FUSE3 (qzsfs,
 qzsfs-fuse, mini-mkfs), or served to MCP clients under a path policy by
 qzsfs-agent.
 QZSBOX: public-key envelopes (qzsbox). The GUI (qzsfs-gui) and the
 passphrase window (qzsfs-unlock) are installed together; the GUI never
 touches the passphrase, which travels over a socketpair from qzsfs-unlock
 to the CLI.
EOF

mkdir -p "$out"
deb="$out/qzfile_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage" "$deb" >/dev/null
echo "== 产物：$deb"
dpkg-deb --info "$deb" | sed -n '1,14p'
