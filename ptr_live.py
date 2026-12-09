# -*- coding: utf-8 -*-
"""ptr_live.py —— 量一遍指针页：抓指针对 + 整段搜索（真机、直读后端）"""

import importlib.machinery
import os
import sys
import time
import tkinter as tk

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()

TARGET = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x21C93FA0BC


def main():
    root = tk.Tk()
    root.withdraw()
    app = nx.App(root)
    app.n = nx.FastNx("127.0.0.1", 6543)
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    root.update()

    print("目标 0x%X" % TARGET, flush=True)
    t0 = time.time()
    app.ptr_dump(then=lambda: None)
    while app.ptr_busy:
        root.update()
        time.sleep(0.02)
    print("抓指针对 + 建索引：%.1f 秒  %s" % (time.time() - t0,
                                          app.ptr_info.cget("text")[:80]), flush=True)
    ix = app.ptr_ix
    print("索引 %d 条" % len(ix), flush=True)

    for (depth, rng) in ((4, 0x2000), (4, 0x4000), (5, 0x8000)):
        t0 = time.time()
        ch = ix.chains(TARGET, depth, rng, nx.ptr_last_for(rng), 8, nx.PTR_MAXNODE,
                       45, 50, stop=lambda: False)
        print("depth=%d range=0x%X → %d 条链，%.1f 秒" % (depth, rng, len(ch), time.time() - t0),
              flush=True)
        for c in ch[:3]:
            print("     main+%X  %s" % (c[0], " -> ".join("%X" % o for o in c[1])))

    app.n.close()
    root.destroy()


if __name__ == "__main__":
    sys.exit(main())
