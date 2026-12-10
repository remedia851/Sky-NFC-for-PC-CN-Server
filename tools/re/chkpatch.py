#!/usr/bin/env python3
"""核对 hook 是否已还原：读目标函数首字节，确认没留下 FF 25 补丁。

用法（需要管理员权限，游戏要正在运行）：
    python tools/re/chkpatch.py
    python tools/re/chkpatch.py --rva 0x15355a0 0x1d856e0

hook 装的是 14 字节 far jump，头两字节是 FF 25。还原之后应该看不到它，
而是函数自己的序言（55 41 57 ... 或 55 56 48 83 ...）。
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import struct
import sys

# 当前校准的客户端 build 432080 / 0.16.9
DEFAULT_RVAS = [0x15355a0, 0x1d856e0]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)


def find_pid(name="Sky.exe"):
    buf = (wt.DWORD * 4096)()
    need = wt.DWORD()
    if not psapi.EnumProcesses(buf, ctypes.sizeof(buf), ctypes.byref(need)):
        return 0
    n = need.value // ctypes.sizeof(wt.DWORD)
    for i in range(n):
        pid = buf[i]
        if not pid:
            continue
        h = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not h:
            continue
        try:
            exe = ctypes.create_unicode_buffer(1024)
            size = wt.DWORD(ctypes.sizeof(exe))
            if k32.QueryFullProcessImageNameW(h, 0, exe, ctypes.byref(size)):
                if exe.value.lower().endswith("\\" + name.lower()):
                    return pid
        finally:
            k32.CloseHandle(h)
    return 0


def module_base(pid):
    h = k32.OpenProcess(0x0410, False, pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        return 0, None
    mods = (wt.HMODULE * 1024)()
    need = wt.DWORD()
    if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods),
                                      ctypes.byref(need), 0x03):
        k32.CloseHandle(h)
        return 0, None
    base = int(mods[0])
    k32.CloseHandle(h)
    return base, h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rva", nargs="*", type=lambda s: int(s, 0),
                    default=DEFAULT_RVAS, help="要检查的函数 RVA")
    ap.add_argument("--bytes", type=int, default=24, help="读多少字节")
    ap.add_argument("--pid", type=int, default=0)
    args = ap.parse_args()

    if sys.platform != "win32":
        print("仅支持 Windows")
        return 2

    pid = args.pid or find_pid()
    if not pid:
        print("没找到 Sky.exe，先启动游戏")
        return 1
    print("Sky.exe pid =", pid)

    h = k32.OpenProcess(0x0410, False, pid)  # VM_READ | QUERY_INFORMATION
    if not h:
        err = ctypes.get_last_error()
        print("打不开进程（error %d）。游戏是提权运行的，本脚本也要以管理员身份运行。" % err)
        return 1

    mods = (wt.HMODULE * 1024)()
    need = wt.DWORD()
    if not psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods),
                                      ctypes.byref(need), 0x03):
        print("EnumProcessModulesEx 失败:", ctypes.get_last_error())
        return 1
    base = int(mods[0])
    print("module base = 0x%x" % base)

    bad = 0
    for rva in args.rva:
        addr = base + rva
        buf = ctypes.create_string_buffer(args.bytes)
        got = ctypes.c_size_t()
        if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf,
                                     args.bytes, ctypes.byref(got)):
            print("  0x%x <- 读失败 error %d" % (addr, ctypes.get_last_error()))
            bad += 1
            continue
        data = buf.raw[:got.value]
        patched = data[:2] == b"\xff\x25"
        print("  0x%x  %s  %s" % (addr, data[:12].hex(" "),
                                  "!! 仍有补丁 (FF 25)" if patched else "已还原"))
        if patched:
            bad += 1

    k32.CloseHandle(h)
    print()
    print("结果:", "全部干净" if bad == 0 else "有 %d 处仍被改动" % bad)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
