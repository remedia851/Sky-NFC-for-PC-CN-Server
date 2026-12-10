r"""Hot-load a freshly built hook DLL into the running game.

The hook exposes a `load <path>` command; the new instance resolves the anchors
itself and takes over the port file, so no game restart is needed. The path may
contain non-ASCII characters (the DLL converts UTF-8 to a wide path).

Usage:
    python tools/re/hotload.py "C:\tmp\hookbuild\sky_hook_final.dll"
"""
import os
import socket
import sys
import time


def rt(name):
    return os.path.join(os.environ.get("APPDATA", ""), "sky-badge", name)


def conn(port, cmd, timeout=25.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(cmd.encode() + b"\n")
    r = s.recv(8192).decode(errors="replace").strip()
    s.close()
    return r


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    dll = os.path.abspath(sys.argv[1])
    if not os.path.isfile(dll):
        print("找不到文件:", dll)
        return 2

    try:
        old = int(open(rt("ipc_port")).read().strip())
    except (OSError, ValueError):
        print("读不到 ipc_port —— hook 还没加载？先在程序里点一次徽章或「诊断」")
        return 1

    print("当前实例端口:", old)
    print("ping ->", conn(old, "ping"))
    print("load ->", conn(old, "load " + dll))

    port = None
    for _ in range(40):
        try:
            cand = int(open(rt("ipc_port")).read().strip())
            if cand != old:
                port = cand
                break
        except (OSError, ValueError):
            pass
        time.sleep(0.5)

    if not port:
        print("新实例没有接管端口（可能加载失败，看 hook.log）")
        return 1

    print("新实例端口:", port)
    ping = conn(port, "ping")
    print("PING:", ping)
    if "fn=0x0" in ping:
        print("→ 新 DLL 也没解析出函数，锚点仍然不对")
        return 1
    print("→ 锚点解析成功，后续注入会走这个实例")
    return 0


if __name__ == "__main__":
    sys.exit(main())
