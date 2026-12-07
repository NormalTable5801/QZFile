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
cargo build --release --manifest-path "$root/Cargo.toml" \
    -p qzsfs-cli -p qzsbox-cli -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs
cargo build --release --manifest-path "$root/Cargo.toml" -p qzsfs-gui --features gui
bindir="$root/target/release"

appdir="$root/target/QZFile.AppDir"
rm -rf "$appdir"
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/applications" \
         "$appdir/usr/share/icons/hicolor/scalable/apps"

for pair in qzsfs-cli:qzsfs qzsbox-cli:qzsbox qzsfs-unlock:qzsfs-unlock \
            qzsfs-fuse:qzsfs-fuse qzsfs-gui:qzsfs-gui qzsfs-mkfs:mini-mkfs; do
    src=${pair%%:*}; bin=${pair##*:}
    install -m 0755 "$bindir/$bin" "$appdir/usr/bin/$bin"
done

cat > "$appdir/usr/share/applications/qzfile.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=QZFile 管理台
Comment=QZSFS 加密卷与 QZSBOX 公钥信封
Exec=qzsfs-gui
Terminal=false
Categories=Utility;Security;
EOF

# 简单的占位图标：不引设计资源，先用一个能看懂的锁形
cat > "$appdir/usr/share/icons/hicolor/scalable/apps/qzfile.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect x="10" y="28" width="44" height="30" rx="6" fill="#3d9a5f"/>
  <path d="M22 28v-8a10 10 0 0 1 20 0v8" fill="none" stroke="#3d9a5f" stroke-width="6"/>
  <circle cx="32" cy="42" r="4" fill="#fff"/>
</svg>
EOF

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
