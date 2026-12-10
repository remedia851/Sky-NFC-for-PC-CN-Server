r"""Locate Game::OnOpenedWithURL in a memory dump, without needing the module base.

Works purely in RVA space: the section dumps are named `<name>_<rva>.bin`, and a
RIP-relative reference resolves to an RVA as well, so no base address is needed.

Usage:
    python tools/re/find_anchor.py "C:\Users\me\AppData\Roaming\sky-badge\dump"
"""
import os
import re
import struct
import sys

# Log strings that only exist inside OnOpenedWithURL. Ordered by usefulness.
NEEDLES = [
    b"Game::OnOpenedWithURL: ",
    b"Game::OnOpenedWithURL failed to parse ",
    b"Game::OnOpenedWithURL failed to identify ",
    b"Game::OnOpenedWithURL failed to extract",
    b" fromNFC: ",
]

RIP_RE = re.compile(rb"[\x48\x4c\x49\x4d][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")


def load_sections(d):
    """{name: (rva, bytes)} from files named <name>_<rva>.bin"""
    out = {}
    for fn in os.listdir(d):
        m = re.match(r"(.+)_([0-9a-fA-F]+)\.bin$", fn)
        if not m:
            continue
        with open(os.path.join(d, fn), "rb") as f:
            out[m.group(1)] = (int(m.group(2), 16), f.read())
    return out


def find_strings(rdata, needles):
    """[(rva, needle)] for every needle occurrence."""
    hits = []
    for needle in needles:
        pos = rdata.find(needle)
        while pos >= 0:
            hits.append((pos, needle))
            pos = rdata.find(needle, pos + 1)
    return hits


def xrefs_in_text(text, text_va, target_rvas):
    """All RVAs whose RIP-relative operand points at one of target_rvas."""
    found = {}
    for m in RIP_RE.finditer(text):
        i = m.start()
        if i + 7 > len(text):
            continue
        disp = struct.unpack_from("<i", text, i + 3)[0]
        rva = text_va + i + 7 + disp
        if rva in target_rvas:
            found.setdefault(rva, []).append(text_va + i)
    return found


def func_start(text, text_va, rva, limit=0x8000):
    """Walk back over int3 padding to the previous function entry."""
    off = rva - text_va
    lo = max(0, off - limit)
    pad = text.rfind(b"\xcc" * 6, lo, off)
    return text_va + pad + 6 if pad >= 0 else None


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    dump_dir = sys.argv[1]
    secs = load_sections(dump_dir)
    if "rdata" not in secs or "text" not in secs:
        print("dump 里缺少 text/rdata 段，实际有:", sorted(secs))
        return 2

    rd_va, rdata = secs["rdata"]
    tx_va, text = secs["text"]
    print("text  RVA 0x%x  %d 字节" % (tx_va, len(text)))
    print("rdata RVA 0x%x  %d 字节" % (rd_va, len(rdata)))

    strings = find_strings(rdata, NEEDLES)
    if not strings:
        print("\n! 没找到 OnOpenedWithURL 的日志串，可能需要换锚点策略")
        return 1

    print("\n找到 %d 个候选字符串:" % len(strings))
    targets = {}
    for pos, needle in strings:
        rva = rd_va + pos
        targets[rva] = needle
        print("  RVA 0x%-8x %r" % (rva, needle.decode("ascii", "replace")))

    xr = xrefs_in_text(text, tx_va, set(targets))
    if not xr:
        print("\n! 这些字符串没有代码引用（可能是纯数据表）")
        return 1

    print("\n代码引用点:")
    starts = {}
    for rva, sites in sorted(xr.items()):
        label = targets[rva].decode("ascii", "replace")
        for site in sites:
            st = func_start(text, tx_va, site)
            print("  %-42r 0x%x  ->  函数头 0x%x (+0x%x)"
                  % (label, site, st, site - st))
            if st is not None:
                starts.setdefault(st, []).append(site)

    print("\n候选函数:")
    for st in sorted(starts):
        off = st - tx_va
        head = text[off:off + 32]
        print("  RVA 0x%-8x 引用 %d 处  首字节 %s"
              % (st, len(starts[st]), head.hex(" ")))
        print("     反汇编可据此确认: 8 个 push + mov eax,frame + call __chkstk")
    return 0


if __name__ == "__main__":
    sys.exit(main())
