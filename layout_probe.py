# -*- coding: utf-8 -*-
"""layout_probe.py —— 连上模拟器后截一张图，看看顶栏 / 底行 / 范围控件的状态"""

import importlib.machinery
import os
import sys
import time
import tkinter as tk
from PIL import ImageGrab

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()


def main():
    root = tk.Tk()
    app = nx.App(root)
    app.n = nx.GdbNx()
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    root.geometry("1040x650+60+60")
    for _ in range(30):
        root.update()
        time.sleep(0.02)
    x, y = root.winfo_rootx(), root.winfo_rooty()
    w, h = root.winfo_width(), root.winfo_height()
    img = ImageGrab.grab(bbox=(x - 8, y - 40, x + w + 8, y + h + 8))
    out = os.path.join(HERE, "layout_emu.png")
    img.save(out)
    print("scope state =", app.scope.cget("state"),
          " lo =", app.lo.cget("state"),
          " info =", app.info.cget("text"))
    app.clear()
    print("clear() 之后 scope =", app.scope.cget("state"))
    print("info 请求宽度 =", app.info.winfo_reqwidth(),
          " 实际宽度 =", app.info.winfo_width())
    print("窗口 =", w, "x", h)
    print("saved", out)
    app.n.close()
    root.destroy()


if __name__ == "__main__":
    sys.exit(main())
