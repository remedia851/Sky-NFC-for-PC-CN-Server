#!/usr/bin/env python3
"""Locate the "tick source" function in a memory dump.

find_anchor.py 只能定位 Game::OnOpenedWithURL（靠它内部的日志字符串做 xref）。
tick 函数（分析事件名 -> 事件 ID 的映射函数）里没有这类字符串，所以

    * 它的识别靠两条：固定的函数序言 + 它第一个 lea rdx,[rip+disp] 指向
      的字符串是 .rdata 里的 "null" 哨兵。
    * find_anchor.py 的输出里不包含它，必须单独跑这个脚本。

用法：
    python tools/re/find_tick.py "%APPDATA%\\sky-badge\\dump"

它读取 text_*.bin / rdata_*.bin（文件名末尾是 RVA），按 RVA 工作，
不需要模块基址，也不依赖具体版本。
"""
import glob
import os
import re
import struct
import sys

# 序言：push rbp/rsi + sub rsp,0x28 + lea rbp,[rsp+0x20] + mov rsi,rcx + lea rdx,[rip+disp]
PROLOGUE = bytes([0x55, 0x56, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x6C,
                  0x24, 0x20, 0x48, 0x89, 0xCE, 0x48, 0x8D, 0x15])

NAME_RE = re.compile(r"^(.+)_([0-9a-fA-F]+)\.bin$")


def find_sections(dump):
    text = rdata = None
    for p in sorted(glob.glob(os.path.join(dump, "*.bin"))):
        m = NAME_RE.match(os.path.basename(p))
        if not m:
            continue
        name = m.group(1).lower()
        rva = int(m.group(2), 16)
        if name == "text":
            text = (p, rva)
        elif name == "rdata":
            rdata = (p, rva)
    return text, rdata


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    dump = sys.argv[1]
    text_s, rdata_s = find_sections(dump)
    if not text_s or not rdata_s:
        print("找不到 text_<rva>.bin / rdata_<rva>.bin，确认目录对吗：", dump)
        return 2

    text = open(text_s[0], "rb").read()
    rdata = open(rdata_s[0], "rb").read()
    tx_va, rd_va = text_s[1], rdata_s[1]
    print("text  RVA 0x%x  %d 字节" % (tx_va, len(text)))
    print("rdata RVA 0x%x  %d 字节" % (rd_va, len(rdata)))
    print()

    hits = []
    i = text.find(PROLOGUE)
    while i >= 0:
        # pattern 之后：disp32 @+17, e8 @+21, 85 c0 0f 84 @+26
        if (i + 34 <= len(text) and text[i + 21] == 0xE8
                and text[i + 26:i + 30] == bytes([0x85, 0xC0, 0x0F, 0x84])):
            disp = struct.unpack_from("<i", text, i + 17)[0]
            tgt = tx_va + i + 21 + disp          # lea 指令下一条的 RVA
            label = b""
            off = tgt - rd_va
            if 0 <= off < len(rdata):
                label = rdata[off:off + 16].split(b"\0")[0]
            hits.append((tx_va + i, disp, label))
        i = text.find(PROLOGUE, i + 1)

    print("序言命中 %d 个。" % len(hits))
    ticks = [(rva, disp, label) for rva, disp, label in hits if label == b"null"]
    print("其中 LEA 指向 \"null\" 的: %d 个" % len(ticks))
    for rva, disp, label in hits:
        mark = "   <== tick" if label == b"null" else ""
        txt = label.decode("ascii", "replace") if label else "(非 .rdata)"
        print("   RVA 0x%-8x  LEA->%r%s" % (rva, txt, mark))

    print()
    if len(ticks) == 1:
        rva, disp, _ = ticks[0]
        off = rva - tx_va
        head = text[off:off + 36]
        print("tick 函数: RVA 0x%x" % rva)
        print("  SIG_HOOK_ADDR 用的 LEA 位移字节: %s  (0x%x)"
              % (" ".join("0x%02X" % b for b in head[17:21]),
                 disp & 0xffffffff))
        print("  MAGIC_* 前 15 字节: %s"
              % " ".join("0x%02X" % b for b in head[:15]))
        print()
        print("下一步到 hook/common.c：")
        print("  #define FIXED_HOOK_TARGET 0x%08xULL" % rva)
        print("  把 SIG_HOOK_ADDR 里 0x48,0x8D,0x15 之后的四个字节改成上面那 4 个")
        return 0
    if not ticks:
        print("没有命中 LEA->\"null\"。可能这一版改了点啥：")
        print("  - 用文本编辑器打开 rdata_*.bin 搜 null，看它附近还有什么字符串")
        print("  - 或直接在序言命中列表里人工找那个肯定高频调用的函数")
        return 1
    print("多个命中，需结合上下文判断哪一个是 tick（通常是签名最像的那个）。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
