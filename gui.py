#!/usr/bin/env python3
"""光遇徽章助手 —— 图形界面版

点击徽章按钮 = 执行一次注入；徽章名字和链接在程序里自己添加/删除。
打包成 EXE 后放在 sky_hook.dll 同一目录即可使用。
"""
import os
import sys
import threading
import time
import traceback
import tkinter as tk
from tkinter import messagebox
from tkinter.scrolledtext import ScrolledText

import badge_inject as bi
import links as linkbook
from runtime import app_dir, load_config

BADGE_FILE = "badges.txt"
HOOK_DLL = "sky_hook.dll"


# ============ 数据存取 ============

def badge_path():
    return os.path.join(app_dir(), BADGE_FILE)


def load_badges():
    book, _path = linkbook.load(badge_path())
    return [(name, url) for name, url in book]


def save_badges(items):
    header = ("# 光遇徽章助手 —— 徽章列表\n"
              "# 在程序界面里添加/删除即可，一般不需要手改这个文件\n\n")
    body = "".join("%s\n%s\n\n" % (name, url) for name, url in items)
    with open(badge_path(), "w", encoding="utf-8", newline="\n") as f:
        f.write(header + body)


def is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ============ 启动声明 ============

DISCLAIMER_TITLE = "免费声明"
DISCLAIMER_MAIN = "本程序完全免费，通过任何付费途径获得本程序的都说明你被骗了。"
DISCLAIMER_SUB = (
    "本程序由作者免费发布，从未授权任何人售卖。\n"
    "如果你是花钱买到的，请立刻要求退款，并向平台举报该卖家。\n"
    "遇到收费版本、激活码、会员解锁等说法，一律是骗局。"
)


def show_disclaimer():
    """模态免费声明。点「我已知晓」继续，关窗口视为放弃并退出。

    必须用独立的 Tk 根窗口：Tk 会把 transient 子窗口的状态传播给已隐藏的
    父窗口，若把 Toplevel 挂到 withdraw() 过的 root 上，弹窗会一直处于
    withdrawn 状态——看不见，但 wait_window 会永远等下去，表现为双击没反应。
    """
    dlg = tk.Tk()
    dlg.title(DISCLAIMER_TITLE)
    dlg.withdraw()
    dlg.resizable(False, False)
    dlg.configure(bg="#ffffff")

    wrap = tk.Frame(dlg, bg="#ffffff", padx=26, pady=22)
    wrap.pack(fill="both", expand=True)

    tk.Label(wrap, text="⚠", font=("Segoe UI", 30), fg="#d9480f",
             bg="#ffffff").pack(anchor="w")
    tk.Label(wrap, text=DISCLAIMER_MAIN, font=("Microsoft YaHei UI", 14, "bold"),
             fg="#1a1a1a", bg="#ffffff", justify="left",
             wraplength=430).pack(anchor="w", pady=(10, 14))
    tk.Label(wrap, text=DISCLAIMER_SUB, font=("Microsoft YaHei UI", 10),
             fg="#555555", bg="#ffffff", justify="left",
             wraplength=430).pack(anchor="w")

    tk.Frame(wrap, bg="#e6e6e6", height=1).pack(fill="x", pady=18)

    accepted = {"v": False}

    def on_ok():
        accepted["v"] = True
        dlg.destroy()

    def on_close():
        dlg.destroy()

    tk.Button(wrap, text="我已知晓，开始使用", command=on_ok,
              font=("Microsoft YaHei UI", 11), bg="#2f6feb", fg="white",
              activebackground="#2559c4", activeforeground="white",
              relief="flat", padx=22, pady=8,
              cursor="hand2").pack(anchor="e")

    dlg.protocol("WM_DELETE_WINDOW", on_close)

    # 布局完成后再定位、显示，避免闪一下左上角
    dlg.update_idletasks()
    w, h = dlg.winfo_width(), dlg.winfo_height()
    x = (dlg.winfo_screenwidth() - w) // 2
    y = (dlg.winfo_screenheight() - h) // 3
    dlg.geometry("%dx%d+%d+%d" % (w, h, x, y))
    dlg.deiconify()
    dlg.lift()
    dlg.focus_force()
    dlg.attributes("-topmost", True)
    dlg.after(600, lambda: dlg.attributes("-topmost", False))

    dlg.mainloop()
    return accepted["v"]


# ============ 主界面 ============

class App:
    def __init__(self, root):
        self.root = root
        self.items = []
        self.buttons = []
        self.busy = False

        root.title("光遇徽章助手")
        root.geometry("620x700")
        root.minsize(520, 560)

        self._build_header()
        self._build_list()
        self._build_form()
        self._build_log()
        self._patch_logging()

        self.reload()
        self.refresh_status()

    # ---- 布局 ----
    def _build_header(self):
        top = tk.Frame(self.root)
        top.pack(fill="x", padx=12, pady=(12, 0))
        tk.Label(top, text="光遇徽章助手", font=("Microsoft YaHei UI", 14, "bold")).pack(side="left")
        self.lbl_status = tk.Label(top, text="正在检测…", fg="#666")
        self.lbl_status.pack(side="right")
        tk.Button(top, text="刷新状态", command=self.refresh_status).pack(side="right", padx=8)
        tk.Button(top, text="诊断", command=self.on_diagnose).pack(side="right")

        tk.Label(self.root, fg="#888", anchor="w",
                 text="点徽章按钮＝执行一次注入。请让游戏窗口保持在前台并动一下鼠标。"
                 ).pack(fill="x", padx=14, pady=(2, 6))

    def _build_list(self):
        wrap = tk.Frame(self.root)
        wrap.pack(fill="both", expand=True, padx=12)
        self.canvas = tk.Canvas(wrap, highlightthickness=1, height=300, bg="#ffffff")
        bar = tk.Scrollbar(wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.list_frame = tk.Frame(self.canvas, bg="#ffffff")
        self.win = self.canvas.create_window((0, 0), window=self.list_frame, anchor="nw")
        self.list_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind(
            "<Configure>",
            lambda e: self.canvas.itemconfigure(self.win, width=e.width))

    def _build_form(self):
        box = tk.LabelFrame(self.root, text=" 添加徽章 ")
        box.pack(fill="x", padx=12, pady=(10, 0))

        row1 = tk.Frame(box)
        row1.pack(fill="x", padx=10, pady=(8, 4))
        tk.Label(row1, text="名字", width=5, anchor="w").pack(side="left")
        self.e_name = tk.Entry(row1)
        self.e_name.pack(side="left", fill="x", expand=True)

        row2 = tk.Frame(box)
        row2.pack(fill="x", padx=10, pady=(0, 8))
        tk.Label(row2, text="链接", width=5, anchor="w").pack(side="left")
        self.e_url = tk.Entry(row2)
        self.e_url.pack(side="left", fill="x", expand=True)
        tk.Button(row2, text="粘贴", width=6,
                  command=self.on_paste).pack(side="left", padx=(6, 0))
        tk.Button(row2, text="添加", width=8, bg="#2d7d46", fg="white",
                  command=self.on_add).pack(side="left", padx=(6, 0))

        self.e_name.bind("<Return>", lambda e: self.e_url.focus_set())
        self.e_url.bind("<Return>", lambda e: self.on_add())

    def _build_log(self):
        box = tk.LabelFrame(self.root, text=" 运行日志 ")
        box.pack(fill="both", expand=False, padx=12, pady=(10, 12))
        self.txt = ScrolledText(box, height=9, state="disabled", wrap="word")
        self.txt.pack(fill="both", expand=True, padx=8, pady=8)

    def _patch_logging(self):
        """让 badge_inject 内部日志显示在窗口里。"""
        def sink(message=""):
            self.log(str(message))
        bi.log = sink

    # ---- 日志与状态 ----
    def log(self, text):
        def _append():
            self.txt.configure(state="normal")
            self.txt.insert("end", text + "\n")
            self.txt.see("end")
            self.txt.configure(state="disabled")
        try:
            self.root.after(0, _append)
        except RuntimeError:
            pass

    def refresh_status(self):
        self.lbl_status.config(text="正在检测…", fg="#666")

        def work():
            try:
                pid = bi.find_sky_pid()
                if pid == 0:
                    text, color = "游戏未运行", "#b23"
                else:
                    hook = bi.HookClient()
                    connected, ping = bi.hook_ready(hook)
                    if connected:
                        text, color = "游戏已连接（#%d）" % pid, "#2d7d46"
                    else:
                        text, color = "游戏在运行，未注入（#%d）" % pid, "#b8860b"
            except Exception:
                text, color = "检测失败", "#b23"
            self.root.after(0, lambda: self.lbl_status.config(text=text, fg=color))

        threading.Thread(target=work, daemon=True).start()

    # ---- 列表 ----
    def reload(self):
        try:
            self.items = load_badges()
        except Exception:
            self.items = []
            self.log("读取徽章列表失败:\n" + traceback.format_exc())
        self.rebuild()

    def rebuild(self):
        for w in self.list_frame.winfo_children():
            w.destroy()
        self.buttons = []
        if not self.items:
            tk.Label(self.list_frame, bg="#ffffff", fg="#999",
                     text="还没有徽章\n在下面填「名字」和「链接」，点「添加」"
                     ).pack(pady=40)
            return
        for idx, (name, url) in enumerate(self.items):
            row = tk.Frame(self.list_frame, bg="#ffffff")
            row.pack(fill="x", padx=6, pady=3)
            btn = tk.Button(row, text="  " + name, anchor="w", height=2,
                            font=("Microsoft YaHei UI", 10),
                            command=lambda i=idx: self.on_pick(i))
            btn.pack(side="left", fill="x", expand=True)
            tk.Button(row, text="删除", width=6, fg="#a33",
                      command=lambda i=idx: self.on_delete(i)
                      ).pack(side="right", padx=(6, 0))
            self.buttons.append(btn)

    # ---- 交互 ----
    def on_paste(self):
        try:
            text = self.root.clipboard_get()
        except Exception:
            text = ""
        if text:
            self.e_url.delete(0, "end")
            self.e_url.insert(0, text.strip())

    def on_add(self):
        name = self.e_name.get().strip()
        url = self.e_url.get().strip()
        if not name:
            messagebox.showwarning("缺少名字", "给这个徽章起个名字吧。")
            return
        ok, note = linkbook.check_url(url)
        if not ok:
            messagebox.showerror("链接无效", note)
            return
        if note:
            if not messagebox.askyesno("确认", note + "\n\n仍然添加？"):
                return
        if name in [n for n, _ in self.items]:
            messagebox.showwarning("重名", "已经有同名徽章了，换个名字。")
            return
        self.items.append((name, url))
        save_badges(self.items)
        self.e_name.delete(0, "end")
        self.e_url.delete(0, "end")
        self.e_name.focus_set()
        self.rebuild()
        self.log("已添加：%s" % name)

    def on_delete(self, idx):
        if self.busy:
            return
        name = self.items[idx][0]
        if not messagebox.askyesno("删除", "删除「%s」？" % name):
            return
        del self.items[idx]
        save_badges(self.items)
        self.rebuild()
        self.log("已删除：%s" % name)

    def on_diagnose(self):
        """加载 DLL、打印解析结果，并让 DLL 把解密后的内存段写到磁盘。

        游戏更新导致锚点失效时，这一步能自动产出重新定位所需的代码段。
        """
        if self.busy:
            return
        self.busy = True
        self._set_buttons(False)
        self.log("")
        self.log("===== 诊断 =====")
        threading.Thread(target=self._diag_worker, daemon=True).start()

    def _diag_worker(self):
        try:
            pid = bi.find_sky_pid()
            if pid == 0:
                self.log("游戏没在运行，先启动光遇")
                return
            self.log("游戏进程 PID %d" % pid)
            res = bi.try_auto_inject()
            self.log("加载 sky_hook.dll: %s" % {True: "成功", False: "失败", None: "游戏未就绪"}.get(res, res))
            hook = bi.HookClient()
            ping = hook.ping()
            self.log("ping: %s" % (ping or "无响应（DLL 没加载？）"))
            if ping and "fn=0x0" in ping:
                self.log("→ fn=0x0，锚点已失效，正在导出内存段…")
            resp = hook.command("dump", timeout=180.0)
            if resp == "dump OK":
                self.log("✓ 内存段已导出到 %APPDATA%\\sky-badge\\dump")
                self.log("  把这个目录发给助手，就能重新定位锚点")
            else:
                self.log("dump: %s" % (resp or "无响应"))
                self.log("  如果 DLL 是旧版本（之前就加载过），请完全退出游戏重开再试")
        except Exception:
            self.log("异常:\n" + traceback.format_exc())
        finally:
            self.root.after(0, self._finish)

    def on_pick(self, idx):
        if self.busy:
            return
        name, url = self.items[idx]
        pid = bi.find_sky_pid()
        if pid == 0:
            messagebox.showwarning(
                "游戏没开",
                "没检测到 Sky.exe。\n请先启动光遇并登录，然后再点徽章。")
            return
        if not os.path.isfile(os.path.join(app_dir(), HOOK_DLL)):
            messagebox.showerror(
                "缺少注入模块",
                "%s 不在程序同目录。\n请把它和本程序放在一起。" % HOOK_DLL)
            return
        self.busy = True
        self._set_buttons(False)
        self.lbl_status.config(text="正在注入…", fg="#b8860b")
        self.log("")
        self.log("===== %s =====" % name)
        threading.Thread(target=self._worker, args=(name, url), daemon=True).start()

    def _worker(self, name, url):
        ok = False
        try:
            cfg = load_config()
            ok = bi.inject_url(url, cfg, bi.HookClient())
        except Exception:
            self.log("异常:\n" + traceback.format_exc())
        if ok:
            self.log("✓ 成功：游戏已执行这次徽章")
        else:
            self.log("✗ 失败：看上面的日志；若停在 queued，请把游戏切到前台动一下")
        self.root.after(0, self._finish)

    def _finish(self):
        self.busy = False
        self._set_buttons(True)
        self.refresh_status()

    def _set_buttons(self, enabled):
        state = "normal" if enabled else "disabled"
        for b in self.buttons:
            try:
                b.config(state=state)
            except tk.TclError:
                pass


# ============ 自检（打包后验证用） ============

def selftest():
    lines = []
    try:
        lines.append("frozen=%s" % getattr(sys, "frozen", False))
        lines.append("app_dir=%s" % app_dir())
        lines.append("admin=%s" % is_admin())
        lines.append("inline_dll=%s" % os.path.isfile(os.path.join(app_dir(), HOOK_DLL)))
        lines.append("badges_file=%s" % badge_path())
        lines.append("badges=%d" % len(load_badges()))
        lines.append("tk=%s" % tk.TkVersion)
        lines.append("pid=%s" % bi.find_sky_pid())
        lines.append("RESULT OK")
    except Exception:
        lines.append(traceback.format_exc())
        lines.append("RESULT FAIL")
    try:
        with open(os.path.join(app_dir(), "selftest.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
    except OSError:
        pass


def crash_log(text):
    """把异常写到 exe 同目录，windowed 模式没控制台，只能落盘。"""
    try:
        with open(os.path.join(app_dir(), "启动错误.txt"), "w",
                  encoding="utf-8") as f:
            f.write(text)
    except OSError:
        pass


def native_message(title, text):
    """兜底提示：不依赖 tkinter，界面起不来时也能看见。"""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text, title, 0x10)
    except Exception:
        pass


def main():
    if "--selftest" in sys.argv:
        selftest()
        return 0

    def hook(exc_type, exc, tb):
        crash_log("".join(traceback.format_exception(exc_type, exc, tb)))
    sys.excepthook = hook

    try:
        if "--no-disclaimer" not in sys.argv:
            if not show_disclaimer():
                return 0

        root = tk.Tk()
        App(root)
        if not is_admin():
            root.after(400, lambda: messagebox.showwarning(
                "建议以管理员身份运行",
                "当前不是管理员权限，注入游戏进程可能失败。\n"
                "如果点徽章提示注入失败，请关掉本程序，右键选择"
                "「以管理员身份运行」。"))
        root.mainloop()
    except Exception:
        tb = traceback.format_exc()
        crash_log(tb)
        native_message("光遇徽章助手 启动失败",
                       "程序启动时出错，详情已写入同目录的"
                       "「启动错误.txt」。\n\n" + tb[-700:])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
