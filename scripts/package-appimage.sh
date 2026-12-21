#!/bin/sh
# AppImage：把 release 二进制 + .desktop + 图标塞进 AppDir，再交给 appimagetool。
#
# 用法：scripts/package-appimage.sh [--out 目录]
#
# 依赖 appimagetool（不属于本项目依赖白名单，属"打包机上的工具"）：
#   https://github.com/AppImage/appimagetool/releases
# 找不到就**直接失败**并告诉你装在哪——不伪造一个"看起来成功"的空壳。
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/target/appimage"
[ "${1:-}" = "--out" ] && out=$2

if ! command -v appimagetool >/dev/null 2>&1; then
    cat >&2 <<'EOF'
缺 appimagetool。装法（任选）：
  - 下载 AppImage 版并放进 PATH：appimagetool-x86_64.AppImage
  - 或者只打 deb：scripts/package-deb.sh --release
本脚本不做"降级产物"：AppImage 的意义是单文件可携带，包装不完整就不该发。
EOF
    exit 1
fi

version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
arch=$(uname -m)

echo "== 编译（release）"
cargo build --release --locked --manifest-path "$root/Cargo.toml" \
    -p qzsfs-cli -p qzsbox-cli -p qzsfs-agent -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
cargo build --release --locked --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
bindir="$root/target/release"

# GUI 是桩（没带 --features gui）就不该发：约 129 KB，按体积判。
[ "$(wc -c < "$bindir/qzsfs-gui")" -ge 1048576 ] || {
    echo "$bindir/qzsfs-gui 是占位桩（忘了 --features gui）" >&2
    exit 1
}

appdir="$root/target/QZFile.AppDir"
rm -rf "$appdir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/applications" \
         "$appdir/usr/share/icons/hicolor/scalable/apps"

for pair in qzsfs-cli:qzsfs qzsbox-cli:qzsbox qzsfs-agent:qzsfs-agent qzsfs-unlock:qzsfs-unlock \
            qzsfs-fuse:qzsfs-fuse qzsfs-gui:qzsfs-gui qzsfs-mkfs:mini-mkfs; do
    src=${pair%%:*}; bin=${pair##*:}
    install -m 0755 "$bindir/$bin" "$appdir/usr/bin/$bin"
done

# desktop 与图标只有一份：packaging/ 里那两个文件，deb 脚本用的是同一对。
install -m 0644 "$root/packaging/qzfile.desktop" \
    "$appdir/usr/share/applications/qzfile.desktop"
install -m 0644 "$root/packaging/qzfile.svg" \
    "$appdir/usr/share/icons/hicolor/scalable/apps/qzfile.svg"

ln -sf usr/share/applications/qzfile.desktop "$appdir/qzfile.desktop"
ln -sf usr/share/icons/hicolor/scalable/apps/qzfile.svg "$appdir/qzfile.svg"
cat > "$appdir/AppRun" <<'EOF'
#!/bin/sh
here=$(dirname "$(readlink -f "$0")")
exec "$here/usr/bin/qzsfs-gui" "$@"
EOF
chmod 0755 "$appdir/AppRun"

mkdir -p "$out"
target="$out/QZFile-${version}-${arch}.AppImage"
ARCH="$arch" appimagetool "$appdir" "$target"
echo "== 产物：$target"
