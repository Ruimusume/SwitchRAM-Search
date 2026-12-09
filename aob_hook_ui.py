# -*- coding: utf-8 -*-
"""aob_hook_ui.py —— 从 AOB 结果直接开钩子对话框，截图确认模板注释"""

import importlib.machinery
import os
import sys
import time
import tkinter as tk

from PIL import ImageGrab

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()

SHOT = os.path.join(HERE, "aob_hook_ui.png")


def log(*a):
    print(*a, flush=True)


def pump(root, seconds):
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.02)


def main():
    root = tk.Tk()
    root.geometry("900x560+20+20")
    app = nx.App(root)
    app.n = nx.FastNx("127.0.0.1", 6543)
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    app.regions = app.n.all_regions()
    pump(root, 0.3)

    rows = app._scan_aob(app._aob_regex("00 00 80 D2"))
    at = rows[0][0]
    log("命中 M+%X，开钩子" % (at - app.n.main_addr))

    before = set(root.winfo_children())
    app.aob_hook(at, "00 00 80 D2")
    pump(root, 0.8)
    wins = [w for w in root.winfo_children() if w not in before
            and isinstance(w, tk.Toplevel)]
    log("开了 %d 个窗口" % len(wins))
    if not wins:
        log("× 没开：", app.status.cget("text"))
        os._exit(1)
    win = wins[-1]
    win.geometry("860x640+70+10")
    pump(root, 0.4)

    def walk(w):
        yield w
        for c in w.winfo_children():
            for x in walk(c):
                yield x

    txt = [w for w in walk(win) if w.winfo_class() == "Text"][0]
    log("标题:", win.title())
    for line in txt.get("1.0", "4.0").splitlines():
        log("   脚本|", line)

    box = (win.winfo_rootx() - 4, win.winfo_rooty() - 30,
           win.winfo_rootx() + win.winfo_width() + 4,
           win.winfo_rooty() + 260)
    ImageGrab.grab(bbox=box, all_screens=True).save(SHOT)
    log("截图:", SHOT)
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
