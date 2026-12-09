# -*- coding: utf-8 -*-
"""ui_live.py —— 真模拟器 + 真实界面：连接 → 搜索 → 再次筛选"""

import importlib.machinery
import os
import sys
import time
import tkinter as tk

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()


def pump(root, stop, seconds=60):
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.02)
        if stop():
            return True
    return False


def main():
    root = tk.Tk()
    root.withdraw()
    app = nx.App(root)
    app.n = nx.FastNx("127.0.0.1", 6543)
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    pump(root, lambda: False, 0.3)

    print("info :", app.info.cget("text"))
    print("BID  :", app.bid, "  映射", len(app.meminfo.get_children()), "行")
    print("范围 :", app.scope.get(), app.scope.cget("state"))
    print("main_range:", ["0x%X" % v for v in app.main_range()])

    app.vtype.set("4 字节")
    app.cond.set(nx.C_EQ)
    app.value.delete(0, "end")
    app.value.insert(0, "28010000")
    t0 = time.time()
    app.do_search()
    ok = pump(root, lambda: bool(app.hits) or not app.b_next.instate(["disabled"]))
    print("\n搜索：%s  候选 %d  用时 %.1f 秒  状态：%s"
          % (ok, len(app.hits), time.time() - t0, app.status.cget("text")))

    rows = app.tree.get_children()
    print("结果表 %d 行，前 3：" % len(rows))
    for iid in rows[:3]:
        print("   ", app.tree.item(iid, "values"))

    print("\n--- 再次筛选：未改变 ---")
    app.cond.set(nx.C_SAME)
    t0 = time.time()
    app.do_next()
    pump(root, lambda: not app.b_next.instate(["disabled"]) and not app.stop, 30)
    time.sleep(0.2)
    root.update()
    print("剩 %d 个，%.1f 秒，状态：%s" % (len(app.hits), time.time() - t0,
                                        app.status.cget("text")))

    print("\n--- 表达式 ---")
    for expr in ("[[main+041F8688]+4AD0]+BC", "main+041F8688"):
        try:
            print("  %-26s → 0x%X" % (expr, app.eval_pointer(expr)))
        except Exception as e:                     # noqa: BLE001
            print("  %-26s × %s" % (expr, str(e).splitlines()[0]))

    app.n.close()
    root.destroy()


if __name__ == "__main__":
    sys.exit(main())
