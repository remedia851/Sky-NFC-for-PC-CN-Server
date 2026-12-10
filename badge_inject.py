#!/usr/bin/env python3
"""Sky badge injection tool (cross-platform)

Three badge sources:
  reader : external NFC reader (libnfc / PC-SC)
  remote : phone relay over HTTP
  links  : a local file of badge URLs captured earlier - no reader, no phone

Every source ends in the same place: a URL handed to the in-game hook, which
executes it on the game thread.

Dependencies:
- Linux:  libnfc (PN532/ACR122) or pcsclite (PC/SC readers)
- Windows: winscard.dll (built-in) or inject_dll.py + sky_hook.dll
"""
import argparse
import os
import signal
import socket
import sys
import time
import unicodedata

import links as linkbook
from runtime import app_dir, find_runtime_file, load_config

DEFAULT_IPC_TIMEOUT = 5.0
HOOK_RETRY_TIMEOUT = 30.0
HOOK_WAIT_POLL = 2.0
AUTO_INJECT_INTERVAL = 10.0


def log(message=""):
    """Print and flush: important when stdout is redirected in the background."""
    print(message, flush=True)


# ============ Hook IPC ============

class HookClient:
    """Small TCP client for the hook, with a cached port and stale-port recovery."""

    def __init__(self):
        self.port = None

    def _read_port(self):
        port_file = find_runtime_file("ipc_port")
        if not port_file:
            return None
        try:
            with open(port_file) as f:
                return int(f.read().strip())
        except (OSError, ValueError):
            return None

    def command(self, cmd, timeout=DEFAULT_IPC_TIMEOUT, quiet=False):
        """Send one command; retry once after rereading the port file."""
        last_error = None
        for _ in (1, 2):
            port = self.port or self._read_port()
            if port is None:
                if not quiet:
                    log("  x hook not running (port file missing)")
                return None
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
                s.sendall(cmd.encode() + b"\n")
                resp = s.recv(8192).decode(errors="replace").strip()
                s.close()
                if not resp:
                    self.port = None
                return resp or None
            except OSError as e:
                last_error = e
                self.port = None
        if not quiet:
            log(f"  x IPC error: {last_error}")
        return None

    def ping(self, quiet=False):
        return self.command("ping", timeout=2.0, quiet=quiet)


def try_auto_inject():
    """Inject sky_hook.dll into Sky.exe on Windows.

    Returns True if injection succeeded, False if it was attempted and failed
    (missing DLL/module or permission error), or None if Sky.exe is not running
    yet (caller should keep waiting and retry).
    """
    if sys.platform != "win32":
        return None

    dll_path = os.path.join(app_dir(), "sky_hook.dll")
    if not os.path.isfile(dll_path):
        log("  x sky_hook.dll not found next to SkyBadgeInject.exe")
        log("    use the complete onedir zip or SkyBadge-Windows bundle")
        return False
    try:
        import inject_dll
    except Exception as e:
        log(f"  x DLL injector module unavailable: {e}")
        return False

    pid = inject_dll.find_pid_by_name("Sky.exe")
    if not pid:
        return None
    log(f"  [hook] injecting sky_hook.dll into Sky.exe (PID {pid})...")
    ok = inject_dll.inject(pid, dll_path)
    if not ok:
        log("  x hook injection failed; if Sky/Steam is elevated, run "
            "SkyBadgeInject.exe as Administrator")
    return ok


def wait_for_hook(hook, timeout=None, announce=False):
    """Wait until the game's main hook process answers; None on timeout.

    timeout=None waits forever (startup/continuous mode). A finite timeout is
    used when a scan is already waiting and the game restarted mid-injection.
    """
    start = time.monotonic()
    next_status = start + 30.0
    warned = False
    auto_inject_done = False
    last_auto_inject = start - AUTO_INJECT_INTERVAL
    while True:
        ping = hook.ping(quiet=True)
        if ping and "main=1" in ping:
            if warned or announce:
                log(f"OK hook connected ({ping})")
            return ping

        now = time.monotonic()
        if (sys.platform == "win32" and not auto_inject_done
                and now - last_auto_inject >= AUTO_INJECT_INTERVAL):
            last_auto_inject = now
            result = try_auto_inject()
            if result is not None:  # None means Sky.exe is not running yet
                auto_inject_done = True

        if not warned:
            log("WARN hook not connected; waiting for the game hook...")
            if sys.platform == "win32":
                log("  Windows: sky_hook.dll is injected automatically when Sky.exe is running.")
                log("  Run SkyBadgeInject.exe as Administrator if Sky/Steam is elevated.")
            else:
                log(f"  Linux launch options: LD_PRELOAD="
                    f"{os.path.join(app_dir(), 'sky_hook.so')} %command%")
            warned = True
        elif now >= next_status:
            log(f"  [hook] still waiting ({now - start:.0f}s)")
            next_status = now + 30.0

        if timeout is not None and now - start >= timeout:
            return None
        time.sleep(HOOK_WAIT_POLL)


# ============ NDEF parsing ============

def parse_ndef(data):
    """Parse NTAG215 NDEF TLV, extract URI (from page 4)"""
    i = 0x10
    while i < len(data) - 4:
        tag = data[i]
        if tag == 0x00:
            i += 1
            continue
        if tag == 0xFE:
            break
        if tag == 0x03:  # NDEF TLV
            if data[i + 1] == 0xFF:
                length = (data[i + 2] << 8) | data[i + 3]
                start = i + 4
            else:
                length = data[i + 1]
                start = i + 2
            return parse_uri_record(data[start:start + length])
        i += 2 + data[i + 1]
    return None


def parse_uri_record(ndef):
    """Parse NDEF URI record (TNF=1, type='U')"""
    if len(ndef) < 5:
        return None
    tnf = ndef[0] & 0x07
    type_len = ndef[1]
    short = bool(ndef[0] & 0x10)
    payload_len = ndef[2] if short else int.from_bytes(ndef[2:6], "big")
    idx = 3 if short else 6
    rec_type = ndef[idx:idx + type_len]
    payload = ndef[idx + type_len:idx + type_len + payload_len]
    if tnf == 1 and rec_type == b"U":
        prefixes = {0x00: "", 0x01: "http://www.", 0x02: "https://www.",
                    0x03: "http://", 0x04: "https://"}
        return prefixes.get(payload[0], "") + payload[1:].decode("utf-8", errors="replace")
    return None


# ============ Local link library (no NFC) ============
#
# A badge only has to reach the game as a URL. The NDEF dump from a reader is
# just an envelope for that URL, so a URL captured earlier can be injected
# directly - no reader, no phone, no badge in hand.

def _disp_width(text):
    """Console width of a string, counting CJK characters as two columns."""
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _pad(text, width):
    return text + " " * max(0, width - _disp_width(text))


def parse_selection(text, count):
    """Parse a menu selection into 0-based indices.

    Accepts '1 3 5' (space/comma separated) and ranges such as '1-3'.
    """
    picks = []
    cleaned = text.replace("，", " ").replace(",", " ").replace("、", " ")
    for token in cleaned.split():
        token = token.replace("~", "-")
        if "-" in token:
            lo_s, _, hi_s = token.partition("-")
            if lo_s.isdigit() and hi_s.isdigit():
                lo, hi = sorted((int(lo_s), int(hi_s)))
                picks.extend(range(lo, hi + 1))
            continue
        if token.isdigit():
            picks.append(int(token))
    out = []
    for p in picks:
        if 1 <= p <= count and (p - 1) not in out:
            out.append(p - 1)
    return out


def print_link_menu(book, path):
    log("")
    log("=" * 62)
    log(f"  本地徽章链接库：{path or '(未找到)'}")
    log(f"  共 {len(book)} 个徽章")
    log("=" * 62)
    if not len(book):
        log("  (空) 请把徽章链接写进 badges.txt：名字一行、链接一行")
        return
    width = min(20, max(_disp_width(name) for name, _ in book))
    for i, (name, url) in enumerate(book, 1):
        log(f"  [{i:2d}] {_pad(name, width)}  {linkbook.describe((name, url))}")
    log("-" * 62)
    log("  输入编号注入：可多选(1 3 5)、可用区间(1-3)")
    log("  a=全部  r=刷新列表  q=退出")


def hook_ready(hook):
    """Non-blocking hook check for menus; returns (connected, ping)."""
    ping = hook.ping(quiet=True)
    return bool(ping and "main=1" in ping), ping


def find_sky_pid():
    """Sky.exe PID on Windows: >0 running, 0 not running, -1 unknown."""
    try:
        import inject_dll
    except Exception:
        return -1
    try:
        return inject_dll.find_pid_by_name("Sky.exe") or 0
    except Exception:
        return -1


_CONSENT = {"asked": False, "ok": False}


def ensure_consent(args):
    """Ask once before the first DLL injection in links mode.

    Loading a DLL into the game process is the step with real consequences, so
    a local-link user gets one explicit confirmation (skippable with --yes).
    """
    if getattr(args, "yes", False) or getattr(args, "dry_run", False):
        return True
    if sys.platform != "win32":
        return True
    if _CONSENT["asked"]:
        return _CONSENT["ok"]
    _CONSENT["asked"] = True
    log("")
    log("!" * 64)
    log("! 接下来会把 sky_hook.dll 加载进 Sky.exe 进程（内存注入），")
    log("! 用来把预存的徽章链接交给游戏，从而不需要 NFC 读写器或手机。")
    log("! 这一步会改动游戏进程内存；若客户端带反外挂/加固，请自行评估风险。")
    log("!" * 64)
    try:
        answer = input("确认注入？[Y/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        log("")
        answer = "n"
    _CONSENT["ok"] = answer in ("", "y", "yes", "是", "1")
    if not _CONSENT["ok"]:
        log("  已取消注入（没有修改游戏进程）")
    return _CONSENT["ok"]


def inject_entry(book, index, cfg, hook, dry_run=False, args=None):
    """Validate and inject one entry from the library."""
    name, url = book[index]
    log("")
    log(f"==> [{index + 1}] {name}")
    ok, note = linkbook.check_url(url)
    if not ok:
        log(f"  x 链接无效：{note}")
        return False
    if note:
        log(f"  ! {note}")
    if dry_run:
        log(f"  [dry-run] 链接有效，跳过注入：{url[:70]}...")
        return True
    if sys.platform == "win32":
        pid = find_sky_pid()
        if pid == 0:
            log("  x 没有检测到 Sky.exe 进程")
            log("    请先启动游戏并完成登录，然后重新选择这个徽章")
            return False
        if pid > 0:
            log(f"  [game] Sky.exe 运行中（PID {pid}）")
    if args is not None and not ensure_consent(args):
        return False
    return inject_url(url, cfg, hook)


def inject_entries(book, indices, cfg, hook, delay, dry_run=False, args=None):
    """Inject a batch in order with a delay between badges."""
    total = len(indices)
    success = 0
    for n, index in enumerate(indices, 1):
        if total > 1:
            log("")
            log(f"--- 第 {n}/{total} 个 ---")
        if inject_entry(book, index, cfg, hook, dry_run, args):
            success += 1
        if n < total:
            log(f"  [wait] {delay:.1f}s 后继续...")
            time.sleep(delay)
    if total > 1:
        log("")
        log(f"汇总：成功 {success}/{total}")
    return success == total


def link_file_arg(args, cfg):
    return (args.file or cfg.get("links", {}).get("file")
            or linkbook.DEFAULT_FILE)


TEMPLATE = ("# 光遇徽章助手 —— 徽章列表\n"
            "# 一行名字、一行链接，交替写；也支持 \"名字 | 链接\"。\n"
            "# 例：\n"
            "# 巫师帽\n"
            "# https://sky.thatg.co/?s=xxxxxx&c=0455E362852190xFFFFFF\n\n")


def explain_empty_book(path_arg, path):
    """列表为空时给准确的原因：文件缺失 / 文件为空 / 内容认不出链接。

    以前这里统一报「未找到徽章链接」，但最常见的情况其实是文件存在、
    里面只有注释——提示词会把人引到错误的方向。
    """
    if path and os.path.isfile(path):
        log(f"x {os.path.basename(path)} 里还没有徽章")
        if os.path.dirname(path):
            log(f"  文件：{os.path.abspath(path)}")
        log("  文件存在，但里面没有能识别的条目（只有注释或空行）。")
        log("  在这个文件里按下面的格式加，保存后重开本程序：")
    else:
        log(f"x 找不到徽章文件：{path_arg}")
        try:
            with open(path_arg, "w", encoding="utf-8", newline="\n") as f:
                f.write(TEMPLATE)
            log(f"  已在 {path_arg} 建好空白模板，格式如下：")
        except OSError:
            log("  需要先建一个徽章列表文件，格式如下：")
    log("")
    log("    巫师帽")
    log("    https://sky.thatg.co/?s=xxxxxx&c=0455E362852190xFFFFFF")
    log("")
    log("  也可以双击「光遇徽章助手.exe」，在界面里点「添加徽章」填名字和链接。")
    log("  徽章链接的获取：别人分享的 sky.thatg.co 链接，或扫码后复制到的链接。")
    return 1


def interactive_links(args, cfg, hook):
    """Numbered menu loop: pick a badge, inject, stay for the next one."""
    path_arg = link_file_arg(args, cfg)
    delay = float(cfg.get("links", {}).get("delay", 2.0))
    book, path = linkbook.load(path_arg)
    if not len(book):
        return explain_empty_book(path_arg, path)

    while True:
        print_link_menu(book, path)
        connected, ping = hook_ready(hook)
        if connected:
            log(f"  hook：已连接  {ping}")
        else:
            log("  hook：未连接（注入时会自动尝试加载 sky_hook.dll；"
                "请先启动游戏并登录）")
        try:
            choice = input("选择> ").strip()
        except (EOFError, KeyboardInterrupt):
            log("")
            log("再见！")
            return 0
        low = choice.lower()

        if low in ("q", "quit", "exit"):
            log("再见！")
            return 0
        if not choice or low in ("l", "list"):
            continue
        if low in ("r", "reload"):
            book, path = linkbook.load(path_arg)
            log(f"  已重新载入：{len(book)} 个徽章")
            continue

        if low in ("a", "all"):
            indices = list(range(len(book)))
        else:
            indices = parse_selection(choice, len(book))
            if not indices:
                hit = book.find(choice)
                if hit:
                    indices = [hit[0]]
                else:
                    hits = book.search(choice)
                    if hits:
                        log("  x 匹配到多个徽章：" + "、".join(h[1] for h in hits))
                    else:
                        log("  x 没有这个编号或名字")
                    continue

        inject_entries(book, indices, cfg, hook, delay, args.dry_run, args)
        book, path = linkbook.load(path_arg)


def run_links_mode(args, cfg, hook):
    """--links entry point: non-interactive when a selection was given."""
    path_arg = link_file_arg(args, cfg)
    book, path = linkbook.load(path_arg)
    if not len(book):
        return explain_empty_book(path_arg, path)

    if args.list:
        print_link_menu(book, path)
        return 0

    delay = float(args.delay if args.delay is not None
                  else cfg.get("links", {}).get("delay", 2.0))

    queries = list(args.pick or []) + list(args.index or [])
    indices = []
    for query in queries:
        hit = book.find(query)
        if not hit:
            hits = book.search(query)
            if hits:
                log(f"x 「{query}」匹配到多个徽章："
                    + "、".join(h[1] for h in hits))
            else:
                log(f"x 未找到徽章「{query}」")
            return 1
        if hit[0] not in indices:
            indices.append(hit[0])

    if args.all:
        indices = list(range(len(book)))

    if indices:
        return 0 if inject_entries(book, indices, cfg, hook, delay,
                                   args.dry_run, args) else 1
    if args.once:
        log("x --once 需要配合 --pick 名字 或 --index 编号 使用")
        return 1
    if not sys.stdin.isatty():
        log("stdin 不是终端；请用 --pick 名字 / --index 编号 / --all / --list")
        return 2
    return interactive_links(args, cfg, hook)


# ============ NFC source selection ============

def reader_backend_name(cfg):
    """Config backend for reader mode; never let config 'remote' hijack it."""
    backend = cfg.get("nfc", {}).get("backend", "auto")
    return "auto" if backend == "remote" else backend


def pick_reader(cfg):
    """Detect an external reader and return its backend name, or None."""
    from nfc import get_backend
    name = reader_backend_name(cfg)
    log(f"  [nfc] detecting external reader ({name})...")
    try:
        backend = get_backend(name)
    except Exception as e:
        log(f"  x reader detection failed: {e}")
        return None
    if not backend:
        log("  x no external NFC reader found (libnfc/PC-SC)")
        return None
    log(f"  [nfc] backend: {backend.name}")
    return backend.name


def choose_mode(args, cfg):
    """Return (mode, backend_name); menu only when no flag and a TTY is present."""
    if args.links:
        return "links", "local-file"
    if args.remote:
        return "remote", "remote"
    if args.reader:
        name = pick_reader(cfg)
        if not name:
            raise SystemExit(1)
        return "reader", name

    if not sys.stdin.isatty():
        log("No mode selected and stdin is not a TTY. "
            "Pass --links, --reader or --remote.")
        raise SystemExit(2)

    while True:
        log("Select badge source:")
        log("  1) 本地预存链接（默认，无需 NFC / 手机）")
        log("  2) External NFC reader (auto-detect libnfc / PC-SC)")
        log("  3) Phone remote (HTTP listener)")
        log("  q) Quit")
        try:
            choice = input("Choice [1/2/3]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            log("\nGoodbye!")
            raise SystemExit(0)
        if choice in ("1", "l", "links", "local"):
            return "links", "local-file"
        elif choice in ("2", "r", "reader"):
            name = pick_reader(cfg)
            if name:
                return "reader", name
        elif choice in ("3", "p", "remote"):
            return "remote", "remote"
        elif choice in ("q", "quit", "exit"):
            log("Goodbye!")
            raise SystemExit(0)
        else:
            log("  invalid choice")


def start_remote(cfg):
    """Start the HTTP listener; return False if the port cannot be bound."""
    from nfc import remote
    port = cfg.get("remote", {}).get("port", 8799)
    if not remote.ensure_server_started():
        log(f"  x cannot start remote listener on 0.0.0.0:{port} (port in use?)")
        return False
    log(f"OK remote listener on 0.0.0.0:{port} (phone scans auto-inject)")
    token = str(cfg.get("remote", {}).get("token", "") or "")
    if not token:
        log("WARN remote.token is empty: any device that can reach this PC on the LAN")
        log("     can inject scans. Set remote.token in config.json and enter it in the app.")
    return True


# ============ Scanning and injection ============

def scan_badge(cfg, backend_name, timeout=None):
    """One finite scan (used by --once); returns (uid, data) or None."""
    from nfc import read_badge
    if timeout is None:
        timeout = cfg.get("nfc", {}).get("scan_timeout", 35)
    if backend_name == "remote":
        log(f"  [scan] Waiting for phone scan... ({timeout}s window)")
    else:
        log(f"  [scan] Place badge on reader... ({timeout}s window, keep it there)")
    try:
        return read_badge(timeout=timeout, backend=backend_name)
    except RuntimeError as e:
        log(f"  x {e}")
        return None


def wait_for_badge(cfg, backend_name):
    """Block until a badge arrives; retry absent/busy readers without exiting."""
    from nfc import read_badge
    while True:
        try:
            return read_badge(timeout=None, backend=backend_name)
        except RuntimeError as e:
            log(f"  x {e}; retrying in 2s...")
            time.sleep(2)
        except OSError as e:
            log(f"  x NFC error: {e}; retrying in 2s...")
            time.sleep(2)


def _tick_count(hook):
    ping = hook.ping(quiet=True)
    if not ping:
        return None
    try:
        return int(ping.split("ticks=")[1])
    except (IndexError, ValueError):
        return None


def _trampoline_alive(hook, wait=1.0):
    """True if the installed trampoline is actually being executed."""
    first = _tick_count(hook)
    if first is None:
        return False
    time.sleep(wait)
    second = _tick_count(hook)
    return second is not None and second > first


def install_hook(hook, cfg):
    """Install the trampoline on a function that runs on the game thread.

    Preferred target is the in-module analytics mapper. Some builds never call
    it during a session (the tick counter stays flat), so 'auto' falls back to
    the game window's WndProc, which runs whenever the window pumps messages.
    """
    mode = str(cfg.get("game", {}).get("hook_mode", "auto")).lower()
    if mode in ("auto", "module"):
        log("  [inject] installing hook (module tick)...")
        resp = hook.command("hook")
        log(f"  [inject] {resp}")
        if resp != "hook OK":
            return False
        if mode != "auto" or _trampoline_alive(hook):
            return True
        log("  [inject] module tick is silent; switching to window-proc hook")
        hook.command("unhook")

    log("  [inject] installing hook (window proc)...")
    resp = hook.command("hookwnd")
    log(f"  [inject] {resp}")
    if resp != "hook OK":
        log("  x window-proc hook unavailable in this hook build")
        return False
    return True


def inject_url(url, cfg, hook):
    """Install the hook if needed, queue the URL, and confirm INJECT done."""
    retry_timeout = float(cfg.get("game", {}).get("hook_retry_timeout", HOOK_RETRY_TIMEOUT))
    ping = wait_for_hook(hook, timeout=retry_timeout)
    if not ping:
        log("  x hook not available; injection dropped")
        return False
    log(f"  [status] {ping}")
    if "hook=0" in ping:
        if not install_hook(hook, cfg):
            return False

    # Queue the URL. A previous injection can still be pending, so retry busy.
    queue_deadline = time.monotonic() + 5.0
    while True:
        resp = hook.command(f"inject {url}")
        log(f"  [inject] {resp}")
        if resp == "queued":
            break
        if resp == "busy" and time.monotonic() < queue_deadline:
            time.sleep(0.5)
            continue
        if resp is None:
            log("  x hook disconnected during inject; waiting...")
            if not wait_for_hook(hook, timeout=retry_timeout):
                return False
            if time.monotonic() < queue_deadline:
                continue
        return False

    # The game executes the URL on its next analytics tick; poll the log.
    log_file = find_runtime_file("hook.log")
    if not log_file:
        log("  x hook.log not found")
        return False
    inject_timeout = float(cfg.get("nfc", {}).get("inject_timeout", 10.0))
    deadline = time.monotonic() + inject_timeout
    anchor = f"CMD:inject {url}"
    while True:
        try:
            with open(log_file, errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        start = next((i for i in range(len(lines) - 1, -1, -1) if anchor in lines[i]), None)
        if start is not None:
            end = next((j for j in range(start + 1, len(lines)) if "CMD:inject " in lines[j]),
                       len(lines))
            hits = [l for l in lines[start + 1:end] if "INJECT" in l]
            if any("INJECT done" in l for l in hits):
                log("  [result] OK injection executed!")
                for line in hits:
                    log(f"  [log] {line}")
                return True
        if time.monotonic() >= deadline:
            break
        time.sleep(0.5)

    log("  [result] injection not executed (still queued?)")
    log("  hint: 若用的是 WndProc 兜底，请让游戏保持在**前台**并动一下鼠标/键盘，")
    log("        注入要等到窗口收到下一条消息才会执行")
    log(f"  [log] {log_file}")
    return False


def handle_badge(result, cfg, hook):
    """Parse one (uid, data) result and inject it; returns True on INJECT done."""
    uid, data = result
    log(f"  OK badge UID: {uid}")
    url = parse_ndef(data)
    if not url:
        log("  x NDEF parse failed")
        return False
    log(f"  OK NDEF URL: {url[:70]}...")
    return inject_url(url, cfg, hook)


def run_loop(mode, backend_name, cfg, hook):
    cooldown = float(cfg.get("nfc", {}).get("cooldown", 3.0))
    last_url = None
    last_time = 0.0
    log("Waiting for badge... (Ctrl+C to quit)")
    while True:
        result = wait_for_badge(cfg, backend_name)
        if not result:
            continue
        uid, data = result
        url = parse_ndef(data)
        if not url:
            log("  x NDEF parse failed")
            continue
        now = time.monotonic()
        if url == last_url and now - last_time < cooldown:
            log("  [skip] duplicate scan within cooldown")
            continue
        log(f"  [{time.strftime('%H:%M:%S')}] OK badge UID: {uid}")
        log(f"  OK NDEF URL: {url[:70]}...")
        last_url, last_time = url, now
        if inject_url(url, cfg, hook):
            last_time = time.monotonic()
        time.sleep(cooldown)
        log("Waiting for next badge... (Ctrl+C to quit)")


def run_once(mode, backend_name, cfg, hook):
    ping = wait_for_hook(hook, timeout=5.0, announce=True)
    if not ping:
        log("  x hook not connected; cannot inject")
        return 1
    result = scan_badge(cfg, backend_name)
    if not result:
        return 1
    return 0 if handle_badge(result, cfg, hook) else 1


# ============ Misc ============

def game_log_path():
    """Auto-locate game log per platform (overridable via config)"""
    cfg = load_config()
    p = cfg.get("game", {}).get("log_path")
    if p and p != "auto":
        return p
    if sys.platform == "win32":
        # Windows Steam default paths (registry lookup ideal; fall back to common locations)
        for base in (os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                     r"C:\Program Files (x86)", r"D:\SteamLibrary", r"E:\SteamLibrary"):
            p = os.path.join(base, "Steam", "steamapps", "common",
                             "Sky Children of the Light", "Sky.log")
            if os.path.exists(p):
                return p
        return None
    # Linux Steam standard paths
    for p in (
        os.path.expanduser("~/.steam/steam/steamapps/common/Sky Children of the Light/Sky.log"),
        os.path.expanduser("~/.local/share/Steam/steamapps/common/Sky Children of the Light/Sky.log"),
    ):
        if os.path.exists(p):
            return p
    return None


def _sigterm(_signum, _frame):
    raise KeyboardInterrupt


def main(argv=None):
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, OSError):
        pass
    try:
        signal.signal(signal.SIGTERM, _sigterm)
    except (AttributeError, ValueError, OSError):
        pass  # Windows may not deliver SIGTERM; Ctrl+C still works

    parser = argparse.ArgumentParser(
        description="Sky badge injection tool: choose a badge source, then inject.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--links", action="store_true",
                       help="本地预存链接模式（不需要 NFC 读写器或手机）")
    group.add_argument("--remote", action="store_true",
                       help="phone relay over HTTP (listener starts immediately)")
    group.add_argument("--reader", action="store_true",
                       help="external NFC reader (auto-detect libnfc / PC-SC)")
    parser.add_argument("--file", metavar="PATH",
                        help="徽章链接表路径（默认 badges.txt，放在工具同目录）")
    parser.add_argument("--pick", action="append", metavar="名字",
                        help="按徽章名字注入，可重复使用")
    parser.add_argument("--index", action="append", metavar="N",
                        help="按列表编号注入（从 1 开始），可重复使用")
    parser.add_argument("--all", action="store_true",
                        help="依次注入列表中的全部徽章")
    parser.add_argument("--list", action="store_true",
                        help="只打印徽章列表，不注入")
    parser.add_argument("--dry-run", action="store_true",
                        help="只校验链接，不真正注入（不连接游戏）")
    parser.add_argument("--delay", type=float, metavar="SEC",
                        help="多个徽章之间的间隔秒数（默认 2）")
    parser.add_argument("--yes", action="store_true",
                        help="跳过首次注入前的确认提示")
    parser.add_argument("--once", action="store_true",
                        help="只执行一次就退出（配合 --pick / --index）")
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.self_test:
        # Exercise the dynamically imported backends for frozen-build CI.
        from nfc import libnfc_cli, pcsc_ctypes, remote  # noqa: F401
        import links as _links  # noqa: F401
        if sys.platform == "win32":
            import inject_dll  # noqa: F401
        log("OK self-test")
        return 0

    log("=" * 60)
    log("  Sky Badge Injection Tool")
    log("=" * 60)
    cfg = load_config()
    hook = HookClient()
    try:
        mode, backend_name = choose_mode(args, cfg)
        log(f"Mode: {mode} ({backend_name})")

        if mode == "links":
            return run_links_mode(args, cfg, hook)
        if mode == "remote" and not start_remote(cfg):
            return 1
        if args.once:
            return run_once(mode, backend_name, cfg, hook)
        wait_for_hook(hook, announce=True)
        return run_loop(mode, backend_name, cfg, hook)
    except KeyboardInterrupt:
        log("\nGoodbye!")
        return 0


if __name__ == "__main__":
    sys.exit(main())
