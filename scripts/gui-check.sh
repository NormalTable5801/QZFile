#!/bin/sh
# GUI 铁律 5 的可执行版本（UI §8 "Parity" 的后半条）：
#   1. 不带 `gui` feature 时，依赖树里没有 eframe / egui；
#   2. 拴出来的桩不超 6 MiB，且直接跑要提示怎么重编、退出码 2。
# 带 `gui` 的那份不在这里编（3 分钟、118 MiB），发布流程单独跑。
set -eu
cd "$(dirname "$0")/.."
: "${CARGO:=${CARGO_BIN:-cargo}}"

tree=$($CARGO tree -p qzsfs-gui --no-default-features -e normal)
if echo "$tree" | grep -Eiq '(^|[^a-z])(eframe|egui)([^a-z]|$)'; then
  echo "FAIL: 不带 gui feature 的依赖树里出现了 eframe/egui" >&2
  echo "$tree" | grep -Ei 'eframe|egui' >&2
  exit 1
fi

$CARGO build --release -p qzsfs-gui --no-default-features >/dev/null 2>&1
bin=target/release/qzsfs-gui
size=$(wc -c < "$bin")
if [ "$size" -gt 6291456 ]; then
  echo "FAIL: 桩 $size B 超过 6 MiB 上限" >&2
  exit 1
fi

out=$(set +e; "$bin" 2>&1; echo "exit=$?")
code=$(echo "$out" | sed -n 's/^exit=//p')
if [ "$code" != "2" ]; then
  echo "FAIL: 桩的退出码是 $code，应为 2" >&2
  echo "$out" >&2
  exit 1
fi
echo "$out" | grep -q "without the GUI" || { echo "FAIL: 桩没有提示怎么重编" >&2; exit 1; }

echo "PASS: 依赖树无 eframe/egui，桩 $size B，退出码 2"
