# -*- coding: utf-8 -*-
"""aob_live.py —— 真机验证 AOB 扫描带指令、以及 AOB→钩子入口（只测到对话框前）"""

import importlib.machinery
import os
import struct
import sys
import time
import tkinter as tk

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()

PAT = " ".join(sys.argv[1:]) or "00 00 80 D2"


def main():
    root = tk.Tk()
    root.withdraw()
    app = nx.App(root)
    app.n = nx.FastNx("127.0.0.1", 6543)
    pid, regs = app.n.prepare(resume=True)
    app._attached((pid, regs))
    app.regions = app.n.all_regions()
    root.update()
    print("main = M  连接 ok  pid=%s  段数=%d" % (pid, len(app.regions)), flush=True)

    rx = app._aob_regex(PAT)
    t0 = time.time()
    rows = app._scan_aob(rx)
    print("AOB %-16s → %d 处，%.2f 秒" % (PAT, len(rows), time.time() - t0), flush=True)
    main_addr = app.n.main_addr
    for a, w in rows[:6]:
        insn = nx.disasm_one(struct.pack("<I", w), a) if w is not None else "(无)"
        print("    %-12s %08X  %-28s%s"
              % (app._m(a), w if w is not None else 0, insn,
                 "   ← 不对齐，钩子 M+%X" % (a & ~3) if a & 3 else ""), flush=True)

    # 钩子计划（不弹窗，只验证能算出 cave / 模板）
    if rows:
        a = rows[0][0] & ~3
        word = struct.unpack("<I", app.n.read(a, 4)[0][:4])[0]
        cave, cave_end = app.code_cave(0x100)
        plan = nx.HookPlan(main_addr, a - main_addr, word, cave, cave_end,
                           nx.disasm_one(struct.pack("<I", word), a))
        plan.note = PAT
        words, code = plan.assemble(plan.template(True))
        print("钩子计划 ok  入口 M+%X  cave M+%X  精简 cave %d 字节"
              % (plan.rva, plan.cave_rva, len(code)), flush=True)
        print("模板首行：%s" % plan.template(True).splitlines()[0], flush=True)

    app.n.close()
    root.destroy()


if __name__ == "__main__":
    sys.exit(main())
