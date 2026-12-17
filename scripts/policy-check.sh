#!/bin/sh
# 红线检查：几条"设计上说过不许有"的东西，用依赖树和源码把它们钉死。
#
# 这里查的不是"能不能跑"，而是"有没有悄悄长出来"：
#   · GUI 依赖树里不许出现 HTTP 客户端 / 自动更新 / 文件对话框 / 图片解码
#   · 口令小窗（qzsfs-unlock）不许链 qzsfs-core / qzsfs-crypto——它不该懂密码学
#   · GUI 前端不许用正则校验文件名（铁律 1：规则只在 core）
#   · 二进制里不许有 URL 字面量（"不联网"要能当场看，不靠承诺）
#
# 用法：scripts/policy-check.sh [--release]
# 退出码 0 = 全过；1 = 有红线被踩（会把踩线项逐条打出来）。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

PROFILE=debug
[ "${1:-}" = "--release" ] && PROFILE=release

fail=0
note() { printf '  %s\n' "$*"; }
bad() { fail=1; printf '✗ %s\n' "$*"; }
ok() { printf '✓ %s\n' "$*"; }

# 一棵依赖树里有没有某个 crate（按名字精确匹配，避免 "image" 撞 "image-webp" 这类误判）。
tree_has() {
    tree=$1
    name=$2
    printf '%s\n' "$tree" | grep -Eq "(^|[ /])${name} v[0-9]" && return 0
    printf '%s\n' "$tree" | grep -Eq "(^|[ /])${name}(\$| )" && return 0
    return 1
}

echo "== 1 GUI 依赖树：不许有联网 / 自动更新 / 文件对话框 / 图片解码"
GUI_TREE=$(cargo tree -p qzsfs-gui --features gui -e normal --prefix none 2>/dev/null || true)
[ -n "$GUI_TREE" ] || { bad "取不到 qzsfs-gui 依赖树"; GUI_TREE=""; }
sec1=0
for c in reqwest hyper ureq curl isahc attourl self_update rfd webbrowser tinyfiledialogs; do
    if tree_has "$GUI_TREE" "$c"; then bad "qzsfs-gui 依赖树里有 $c"; sec1=1; fi
done
# `image` 是 eframe 的默认依赖（加载内嵌图标/纹理），不是直接依赖：
# 允许存在，但**必须**只被 eframe 拉进来——否则就是有人拿它去解用户图片了。
if tree_has "$GUI_TREE" image; then
    parent=$(cargo tree -p qzsfs-gui --features gui -e normal -i image --prefix none 2>/dev/null \
        | sed -n '2p' | sed 's/^[^A-Za-z0-9_-]*//' | awk '{print $1}')
    if [ "$parent" = "eframe" ]; then
        note "image 由 eframe 带入（内嵌图标用），无直接依赖——见 docs/UI-ASSESSMENT.md §8"
    else
        bad "image 不是 eframe 带进来的（父节点 $parent）：有人在直接解图片"; sec1=1
    fi
fi
[ "$sec1" = 0 ] && ok "GUI 依赖树干净（无 HTTP 客户端 / 自动更新 / 文件对话框）"

echo "== 2 口令小窗：不许链 core / crypto / 重型 egui 插件"
HELPER_TREE=$(cargo tree -p qzsfs-unlock -e normal --prefix none 2>/dev/null || true)
[ -n "$HELPER_TREE" ] || bad "取不到 qzsfs-unlock 依赖树"
sec2=0
for c in qzsfs-core qzsfs-crypto qzsbox-core egui_extras egui_plot rfd; do
    if tree_has "$HELPER_TREE" "$c"; then bad "qzsfs-unlock 依赖树里有 $c"; sec2=1; fi
done
tree_has "$HELPER_TREE" eframe && note "（有 eframe：小窗本体，设计如此）"
[ "$sec2" = 0 ] && ok "qzsfs-unlock 依赖树只有 eframe + qzsfs-format + zeroize 这一层"

echo "== 3 GUI 前端：不许自己写文件名规则"
if cargo tree -p qzsfs-gui --features gui -e normal --prefix none 2>/dev/null | grep -Eq '(^| )regex v'; then
    bad "qzsfs-gui 依赖树里有 regex（文件名规则应只在 core）"
fi
sec3=0
if cargo tree -p qzsfs-gui --features gui -e normal --prefix none 2>/dev/null | grep -Eq '(^| )regex v'; then
    bad "qzsfs-gui 依赖树里有 regex（文件名规则应只在 core）"; sec3=1
fi
if grep -Rn --include='*.rs' -E 'Regex::new|regex::' crates/qzsfs-gui/src 2>/dev/null | head -5 | grep -q .; then
    bad "crates/qzsfs-gui/src 里出现 Regex"; sec3=1
fi
[ "$sec3" = 0 ] && ok "GUI 源码里没有正则，也没有 regex 依赖"

echo "== 4 URL 字面量：想联网就得先有个地址"
# 判据分两层。第一版只查 strings，结果 debug 构建里 egui 的**文档注释**
# （issue 地址、shadertoy 链接）被 debuginfo 一起带进来，红得莫名其妙。
#
# 第一层（主判据）：本仓库的源码里有没有 URL 字符串字面量。
# 要联网必须有个地址，注释里的 http:// 不算——所以只匹配引号开头的。
url_src=$(grep -Rn --include='*.rs' -E '"https?://' \
    crates/qzsfs-gui/src crates/qzsfs-unlock/src crates/qzsfs-cli/src \
    crates/qzsbox-cli/src crates/qzsfs-fuse/src crates/qzsfs-core/src \
    crates/qzsbox-core/src 2>/dev/null || true)
if [ -n "$url_src" ]; then
    bad "源码里有 URL 字面量："
    printf '%s\n' "$url_src" | sed 's/^/      /'
else
    ok "源码里没有 URL 字面量（GUI / 小窗 / CLI / 后端）"
fi

# 第二层：二进制里剩下的。已知第三方文案（eframe/egui 的 panic 提示与文档注释，
# clap 的 bug-report 提示 github.com/clap-rs/clap/issues）放过，白名单是**具体域名**
# （clap 只放 issue 仓库那一条路径），不是"含 github 就放行"——新冒出来的地址照样红。
for bin in qzsfs-gui qzsfs qzsbox; do
    p="target/$PROFILE/$bin"
    [ -f "$p" ] || { note "跳过 $bin（没编 $PROFILE 版）"; continue; }
    hits=$(strings -a "$p" 2>/dev/null | grep -E 'https?://[A-Za-z0-9]' \
        | grep -vE 'github\.com/(emilk|rerun-io)|shadertoy\.com|demofox\.org|github\.com/clap-rs/clap' | sort -u | head -5)
    if [ -n "$hits" ]; then
        bad "$bin 里有来路不明的 URL："
        printf '%s\n' "$hits" | sed 's/^/      /'
    else
        ok "$bin 无来路不明的 URL"
    fi
done

echo "== 5 GUI 二进制是"真 GUI"（带 --features gui）"
if [ -f "target/$PROFILE/qzsfs-gui" ]; then
    # 按体积判：桩约 129 KB，真界面 7 MB 以上。提示语已经英文化，
    # 按中文 grep 会永远"通过"，那是假绿。
    gui_bytes=$(wc -c < "target/$PROFILE/qzsfs-gui")
    if [ "$gui_bytes" -lt 1048576 ]; then
        bad "target/$PROFILE/qzsfs-gui 只有 $gui_bytes 字节，是桩：要 cargo build -p qzsfs-gui --features gui"
    else
        ok "target/$PROFILE/qzsfs-gui 是带 GUI 的构建（$gui_bytes 字节）"
    fi
fi

if [ "$fail" != 0 ]; then
    echo
    echo "有红线被踩（见上面 ✗ 行）。"
    exit 1
fi
echo
echo "== PASS 红线全过"
