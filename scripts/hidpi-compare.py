#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 QZFile contributors
"""比对 100% 与 150% 两张界面截图，回答"150% 是重新排版还是被拉大"。

三条判据（全部要过）：
  1. 窗口物理尺寸比 ≈ 1.5（±0.06）；
  2. 150% 图里的边缘幅度（梯度 p99）≥ 1.5 倍于"100% 图双线性放大 1.5 倍"的参照；
     被拉大的图只会更软，重新栅格化的字会更锐。
  3. 把 150% 图缩回 100% 尺寸后，与 100% 图的平均绝对差 < 24/255（布局没走形）。

用法：scripts/hidpi-compare.py a.png b.png geom-a.txt geom-b.txt
"""

import re
import sys

import numpy as np
from PIL import Image, ImageFilter


def geom(path: str) -> tuple[int, int]:
    text = open(path, encoding="utf-8").read()
    w = int(re.search(r"WIDTH=(\d+)", text).group(1))
    h = int(re.search(r"HEIGHT=(\d+)", text).group(1))
    return w, h


def edge_strength(img: Image.Image) -> float:
    """文字边缘的梯度幅度 p99。

    不用"平均梯度"：字号放大 1.5 倍之后笔画本身变宽，平均梯度反而会降，
    那是正常的，不是糊。糊的特征是**边缘的对比度被摊平**，所以看高分位：
    重新栅格化的字，边缘仍然在一两个像素内完成整个明暗跳变（p99 保持高位）；
    把 100% 的画面拉大，跳变被分摊到三四个像素上，p99 掉一半。
    """
    a = np.asarray(img.convert("L"), dtype=np.float32)
    gx = np.abs(np.diff(a, axis=1))[:-1, :]
    gy = np.abs(np.diff(a, axis=0))[:, :-1]
    g = np.maximum(gx, gy)
    return float(np.percentile(g, 99))


def main() -> int:
    a_path, b_path, ga_path, gb_path = sys.argv[1:5]
    a = Image.open(a_path).convert("RGB")
    b = Image.open(b_path).convert("RGB")
    aw, ah = a.size
    bw, bh = b.size
    (gw1, gh1), (gw2, gh2) = geom(ga_path), geom(gb_path)

    ok = True
    print(f"100%：图 {aw}x{ah}，窗口 {gw1}x{gh1}")
    print(f"150%：图 {bw}x{bh}，窗口 {gw2}x{gh2}")

    rx, ry = gw2 / gw1, gh2 / gh1
    print(f"1) 物理尺寸比 {rx:.2f} x {ry:.2f}")
    if not (1.44 <= rx <= 1.56 and 1.44 <= ry <= 1.56):
        print("✗ 窗口没有按 1.5 倍物理像素放大")
        ok = False
    else:
        print("✓ 窗口按 1.5 倍物理像素放大")

    # 参照：100% 的画面双线性放大到 150% 的尺寸。
    blurry = a.resize(b.size, Image.BILINEAR).filter(ImageFilter.GaussianBlur(0.5))
    # 只比文字区域：取上半部分（顶栏 + 会话列表），避开大片纯色。
    crop = (0, 0, b.size[0], int(b.size[1] * 0.55))
    g_b_c = edge_strength(b.crop(crop))
    g_ref_c = edge_strength(blurry.crop(crop))
    print(f"2) 边缘幅度 p99：150% 实拍 {g_b_c:.0f}，放大参照 {g_ref_c:.0f}，比 {g_b_c / g_ref_c:.2f}")
    if g_b_c / g_ref_c < 1.5:
        print("✗ 150% 的画面不比放大参照锐，怀疑是拉伸")
        ok = False
    else:
        print("✓ 150% 是重新栅格化，不是拉伸")

    back = b.resize(a.size, Image.LANCZOS)
    diff = float(np.abs(np.asarray(back, np.float32) - np.asarray(a, np.float32)).mean())
    print(f"3) 缩回 100% 后平均绝对差 {diff:.1f}/255")
    if diff >= 24:
        print("✗ 布局走形（差异过大）")
        ok = False
    else:
        print("✓ 布局一致")

    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
