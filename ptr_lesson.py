# -*- coding: utf-8 -*-
"""ptr_lesson.py —— 用真机数据演示 maxdepth / offsetrange / offsetnum 各自影响什么

会建一次索引（约 8 秒），然后把同一个目标的链数按参数变化列出来，
并把一条真实链逐跳读出来，证明它是怎么走到目标的。
"""

import importlib.machinery
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()


def build(n):
    src, dst = [], []
    n.pause()
    try:
        n.dump_ptr(lambda block, phase: (
            src.extend(struct.unpack_from("<%dQ" % (len(block) // 8), block)[0::2]),
            dst.extend(struct.unpack_from("<%dQ" % (len(block) // 8), block)[1::2])))
    finally:
        n.resume()
    ix = nx.PtrIndex()
    ix.build(nx.array("Q", src), nx.array("Q", dst), (n.main_addr, n.main_addr + n.main_size),
             (n.heap_addr, n.heap_end))
    return ix


def run(ix, target, depth, rng, num, budget=30):
    t0 = time.time()
    ch = ix.chains(target, depth, rng, nx.ptr_last_for(rng), num,
                   nx.PTR_MAXNODE, budget, 5000, stop=lambda: False)
    return ch, time.time() - t0


def walk(n, chain):
    """按链走一遍，打印每一跳的地址和读到的值，最后确认落在目标。"""
    base_off, offs = chain
    addr = n.main_addr + base_off
    print("    main+%X = 0x%X" % (base_off, addr))
    for k, off in enumerate(offs):
        d, _ = n.read(addr, 8)
        p = struct.unpack("<Q", d)[0]
        nxt = p + (offs[k + 1] if k + 1 < len(offs) else 0)
        print("      [0x%X] = 0x%X  %+X → 0x%X" % (addr, p, off, p + off))
        addr = p + off
    return addr


def main():
    n = nx.FastNx("127.0.0.1", 6543)
    n.prepare()
    t0 = time.time()
    ix = build(n)
    print("索引：%d 对，%.1f 秒\n" % (len(ix), time.time() - t0))

    target = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x21C93FA0BC
    print("目标 0x%X（就是 [[main+041F8688]+4AD0]+BC 算出来的地址）\n" % target)

    print("=== 1) 只看 maxdepth（范围固定 0x2000、候选 8）===")
    for d in (1, 2, 3, 4, 5, 6):
        ch, sec = run(ix, target, d, 0x2000, 8)
        print("  depth=%d → %4d 条链，%5.2f 秒" % (d, len(ch), sec))

    print("\n=== 2) 只看 offsetrange（深度固定 4、候选 8）===")
    for r in (0x100, 0x400, 0x800, 0x2000, 0x8000, 0x20000):
        ch, sec = run(ix, target, 4, r, 8)
        print("  range=0x%-6X → %4d 条链，%5.2f 秒" % (r, len(ch), sec))

    print("\n=== 3) 只看 offsetnum（深度 4、范围 0x2000）===")
    for k in (1, 2, 4, 8, 16, 64):
        ch, sec = run(ix, target, 4, 0x2000, k)
        print("  num=%-3d → %4d 条链，%5.2f 秒" % (k, len(ch), sec))

    ch, _ = run(ix, target, 4, 0x2000, 8)
    if ch:
        print("\n=== 拿一条真实链走一遍（看它怎么落到目标）===")
        c = sorted(ch, key=lambda x: len(x[1]))[0]
        print("  链：main+%X  %s" % (c[0], " -> ".join("%X" % o for o in c[1])))
        end = walk(n, c)
        print("  终点 0x%X  目标 0x%X  %s" % (end, target, "✓" if end == target else "×"))

        print("\n  换成更大范围，会多出哪些链（前 3 条新的）：")
        ch_big, _ = run(ix, target, 5, 0x20000, 8)
        old = set((b, o) for b, o in ch)
        fresh = [x for x in ch_big if (x[0], x[1]) not in old]
        for x in fresh[:3]:
            print("     main+%X  %s" % (x[0], " -> ".join("%X" % o for o in x[1])))
    n.close()


if __name__ == "__main__":
    sys.exit(main())
