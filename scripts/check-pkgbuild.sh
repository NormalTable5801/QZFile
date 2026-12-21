#!/bin/sh
# PKGBUILD 的"能装"验证：不装 Arch，也能把 package() 跑一遍。
#
# 为什么这么做：`bash -n` 只证明语法没错，证明不了"清单里那七个文件真的存在、
# 装出来能跑"。这里 source 一遍 PKGBUILD、给一个假的 $pkgdir，直接调 package()，
# 然后逐个核对：文件在不在、是不是可执行、GUI 是不是"真 GUI"（不是没带
# --features gui 的桩）、动态依赖是不是只有 glibc 那一层。
#
# 真正的 `makepkg -f` 仍然要在 Arch 上跑（本机没有 pacman/makepkg），
# 这里只把"能验证的部分"验掉。
#
# 用法：scripts/check-pkgbuild.sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

[ -f packaging/PKGBUILD ] || { echo "缺 packaging/PKGBUILD" >&2; exit 1; }
[ -x target/release/qzsfs-gui ] || {
    echo "先跑：cargo build --release -p qzsfs-cli -p qzsbox-cli -p qzsfs-agent -p qzsfs-unlock -p qzsfs-fuse -p qzsfs-mkfs" >&2
    echo "      cargo build --release -p qzsfs-gui --features gui" >&2
    exit 1
}

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT INT TERM

echo "== 1 用假 \$pkgdir 调一遍 package()"
pkgdir="$T/pkg"
startdir="$ROOT/packaging"
pkgname=qzfile
export pkgdir startdir pkgname
bash -c '. "$startdir/PKGBUILD"; package'

echo "== 2 清单核对"
fail=0
bad() { fail=1; printf '✗ %s\n' "$*"; }
for b in qzsfs qzsbox qzsfs-agent qzsfs-unlock qzsfs-fuse qzsfs-gui mini-mkfs; do
    p="$pkgdir/usr/bin/$b"
    if [ ! -x "$p" ]; then bad "$b 没装上或不可执行"; continue; fi
    printf '✓ %s（%s）\n' "$b" "$(stat -c '%a' "$p")"
done
[ -f "$pkgdir/usr/share/doc/qzfile/README.md" ] && printf '✓ README.md\n' || bad "README.md 没装上"

echo "== 3 GUI 不是桩"
# 按体积判：桩约 129 KB，真界面 7 MB 以上。别按提示语判——那是用户可见字符串，
# 改成英文之后按中文 grep 只会一直"通过"。
gui_bytes=$(wc -c < "$pkgdir/usr/bin/qzsfs-gui")
if [ "$gui_bytes" -lt 1048576 ]; then
    bad "装进去的 qzsfs-gui 只有 $gui_bytes 字节，是桩（build() 少了 --features gui）"
else
    printf '✓ qzsfs-gui 带 GUI（%s 字节）\n' "$gui_bytes"
fi

echo "== 4 动态依赖只到 glibc 那一层"
for b in qzsfs qzsbox qzsfs-gui; do
    deps=$(ldd "$pkgdir/usr/bin/$b" 2>/dev/null | awk '/=>/ {print $1}' | sort -u | tr '\n' ' ')
    printf '  %-12s %s\n' "$b" "$deps"
    case " $deps " in
        *" libfuse"*|*" libssl"*|*" libcrypto"*) bad "$b 链了不该链的库：$deps" ;;
    esac
done

if [ "$fail" != 0 ]; then
    echo
    echo "PKGBUILD 的 package() 有问题（见 ✗）。"
    exit 1
fi
echo
echo "== PASS package() 清单/权限/产物都成立（真 makepkg 仍需在 Arch 上跑）"
