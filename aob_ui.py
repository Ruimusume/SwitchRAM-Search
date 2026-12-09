# -*- coding: utf-8 -*-
"""aob_ui.py —— 真模拟器：打开 AOB 窗口、搜一次、截图（分步打日志）"""

import importlib.machinery
import os
import sys
import time
import tkinter as tk

from PIL import ImageGrab

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()

SHOT = os.path.join(HERE, "aob_ui.png")
WANT_MENU = "--menu" in sys.argv


def log(*a):
    print(*a, flush=True)


def pump(root, seconds):
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.02)


def main():
    root = tk.Tk()
    root.geometry("1000x620+40+40")
    app = nx.App(root)
    app.n = nx.FastNx("127.0.0.1", 6543)
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    app.regions = app.n.all_regions()
    pump(root, 0.4)
    log("连上了 pid=%s 段=%d" % (pid, len(app.regions)))

    before = set(root.winfo_children())
    app.code_find()
    pump(root, 0.3)
    win = [w for w in root.winfo_children() if w not in before
           and isinstance(w, tk.Toplevel)][-1]
    win.geometry("660x460+60+60")
    log("AOB 窗口已开")

    def walk(w):
        yield w
        for c in w.winfo_children():
            for x in walk(c):
                yield x

    ent = [w for w in walk(win) if w.winfo_class() == "TEntry"][0]
    tree = [w for w in walk(win) if w.winfo_class() == "Treeview"][0]
    ent.delete(0, "end")
    ent.insert(0, "00 00 80 D2")
    ent.event_generate("<Return>")
    log("已点查找")
    for i in range(200):
        pump(root, 0.05)
        if tree.get_children():
            break
    pump(root, 0.3)
    log("行数", len(tree.get_children()))
    for iid in tree.get_children()[:5]:
        log("   ", tree.item(iid, "values"))

    if WANT_MENU and tree.get_children():
        iid = tree.get_children()[0]
        tree.selection_set(iid)
        pump(root, 0.2)
        log("弹右键…")
        tree.event_generate("<Button-3>", x=40, y=30,
                            rootx=win.winfo_rootx() + 120,
                            rooty=win.winfo_rooty() + 120)
        pump(root, 0.5)
        log("右键已弹")

    box = (win.winfo_rootx() - 4, win.winfo_rooty() - 30,
           win.winfo_rootx() + win.winfo_width() + 4,
           win.winfo_rooty() + win.winfo_height() + 4)
    ImageGrab.grab(bbox=box, all_screens=True).save(SHOT)
    log("截图:", SHOT)
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
