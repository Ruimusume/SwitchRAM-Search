# -*- coding: utf-8 -*-
"""gdb_map_probe.py —— 模拟器 GDB Stub 内存映射探针（只读）

用途：在 eden / yuzu 系模拟器上确认三件事
  1. qRcmd,mappings 能不能拿到完整内存映射（起止 / 权限 / 名字）
  2. qRcmd,info 能不能拿到 TID / BID
  3. 直接从 main 读内存有多快（决定搜索/未知值扫描可不可行）

它不改任何内存，只在开头放行一次（c），让停在入口的游戏继续跑。

用法：
    py -3 gdb_map_probe.py                # 默认 127.0.0.1:6543
    py -3 gdb_map_probe.py 127.0.0.1 6543
"""

import re
import socket
import sys
import time

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 6543

HEX_ONLY = re.compile(r"^[0-9A-Fa-f]+$")
RANGE_RE = re.compile(r"(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)\s+(\S+)(.*)")


class Rsp(object):
    def __init__(self, host, port, timeout=8.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""

    def send(self, payload):
        data = payload.encode()
        self.sock.sendall(b"$" + data + b"#%02x" % (sum(data) & 0xFF))

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise IOError("连接被对端关闭")
        self.buf += chunk

    def recv(self):
        while True:
            while self.buf[:1] in (b"+", b"-"):
                if self.buf[:1] == b"-":
                    raise IOError("收到 NAK")
                self.buf = self.buf[1:]
            if b"$" not in self.buf:
                self._fill()
                continue
            start = self.buf.index(b"$")
            end = self.buf.find(b"#", start)
            if end < 0 or len(self.buf) < end + 3:
                self._fill()
                continue
            payload = self.buf[start + 1:end]
            self.buf = self.buf[end + 3:]
            self.sock.sendall(b"+")
            return payload.decode("ascii", "replace")

    def cmd(self, payload, timeout=None):
        old = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            self.send(payload)
            return self.recv()
        finally:
            try:
                self.sock.settimeout(old)
            except OSError:
                pass

    def monitor(self, text):
        """qRcmd：eden 回的是十六进制文本，需要解码"""
        try:
            r = self.cmd("qRcmd," + text.encode().hex(), timeout=6)
        except (OSError, IOError):
            return ""
        if r and len(r) % 2 == 0 and HEX_ONLY.match(r):
            try:
                return bytes.fromhex(r).decode("utf-8", "replace")
            except ValueError:
                pass
        return r if r not in ("OK", "") else ""


def main():
    print("连接 %s:%d …" % (HOST, PORT))
    try:
        g = Rsp(HOST, PORT)
    except OSError as e:
        print("× 连不上：%s" % e)
        print("  检查：eden 设置里是否勾了「Enable GDB Stub」，端口是否 %d" % PORT)
        return 1

    print("✓ 已连接")
    try:
        print("  qSupported → %s" % (g.cmd("qSupported:multiprocess+;swbreak+;hwbreak+", timeout=4)[:200]))
    except (OSError, IOError) as e:
        print("  qSupported 无回复：%s" % e)

    try:
        print("  ? → %s" % g.cmd("?", timeout=3)[:80])
    except (OSError, IOError):
        pass

    # 让停在入口的模拟器跑起来（运行中没有回包，只发不等）
    g.send("c")
    time.sleep(0.4)
    try:
        g.sock.settimeout(0.2)
        g.sock.recv(4096)
    except OSError:
        pass
    g.sock.settimeout(8.0)
    g.buf = b""
    print("✓ 已放行（游戏继续运行）\n")

    # ---- 映射 ----
    t0 = time.time()
    text = g.monitor("mappings")
    dt = time.time() - t0
    print("=== qRcmd,mappings（%.2f 秒，%d 字符）===" % (dt, len(text)))
    if not text:
        print("× 没有返回内容 —— stub 可能不支持 mappings")
    else:
        lines = [l for l in text.splitlines() if l.strip()]
        print("共 %d 行，前 6 行：" % len(lines))
        for l in lines[:6]:
            print("   " + l)

        maps = []
        for l in lines:
            m = RANGE_RE.search(l)
            if m:
                maps.append((int(m.group(1), 16), int(m.group(2), 16),
                             m.group(3), m.group(4).strip()))
        total = sum(b - a for a, b, _p, _n in maps)
        print("\n解析到 %d 个区段，合计 %.1f MB" % (len(maps), total / 1048576.0))
        code = [r for r in maps if "x" in r[2].lower()]
        if code:
            main_start, main_end, perms, name = max(code, key=lambda r: r[1] - r[0])
            print("最大可执行段（应当就是 main）：0x%X - 0x%X（%.1f MB）%s %s"
                  % (main_start, main_end, (main_end - main_start) / 1048576.0, perms, name))
            # 读速度
            for size in (0x1000, 0x100000):
                t0 = time.time()
                ok = 0
                try:
                    payload = g.cmd("m%x,%x" % (main_start, size), timeout=20)
                    ok = len(payload) // 2
                except (OSError, IOError) as e:
                    print("× 读 0x%X 字节失败：%s" % (size, e))
                dt = time.time() - t0
                if dt > 0 and ok:
                    print("  读 %6d 字节用 %.2f 秒 → %.1f MB/s"
                          % (ok, dt, ok / 1048576.0 / max(dt, 1e-6)))

    # ---- info（TID / BID）----
    info = g.monitor("info")
    print("\n=== qRcmd,info ===")
    if info:
        for l in info.splitlines()[:10]:
            print("   " + l)
    else:
        print("× 没有返回内容")

    # ---- qMemoryRegionInfo（标准 GDB 扩展，看看支持不支持）----
    print("\n=== qMemoryRegionInfo（标准扩展，可选）===")
    for addr in (0x0, 0x80000000):
        try:
            r = g.cmd("qMemoryRegionInfo:%x" % addr, timeout=3)
        except (OSError, IOError) as e:
            r = "<超时/错误：%s>" % e
        print("   @0x%X → %r" % (addr, r[:120]))

    g.sock.close()
    print("\n完成。请把上面整段输出发我。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
