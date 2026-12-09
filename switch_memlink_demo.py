# -*- coding: utf-8 -*-
"""
Switch MemLink Demo · sys-botbase / 模拟器 GDB Stub
===================================================

作者：露易娘（Ruimusume）

一个可独立运行的最小演示，展示两件事：

1. **同一套“读内存 / 写内存 / 指针链”接口，同时支持两种后端**
   - sys-botbase：Switch 上的文本协议（TCP 6000 端口）
   - GDB Stub  ：eden / yuzu 系模拟器内置的 GDB Remote Serial Protocol（默认 6543）

2. **上层只认抽象接口**：解析 `[[main+OFF]+OFF]+OFF` 形式的指针链、
   读任意长度、写任意长度，两种后端代码完全通用。

连接成功后显示：
  TID（Title/Program Id）、BID（Build Id）、MAIN、HEAP

界面功能：
  - 输入指针表达式 → 解析出绝对地址（会显示每一跳的中间结果）
  - 读：按字节数读取，显示 HEX / 无符号整数 / ASCII
  - 写：HEX 或十进制，按小端写入，写完自动回读校验
  - 日志窗：带时间戳，成功/失败分色

说明：这里只有“连接 + 吞吐内存”的通用逻辑，不含任何游戏的地址/版本判断。
      指针表达式里的 `[[main+041F8688]+4AD0]+AC` 只是写法示例，
      实际使用时换成你自己游戏里的指针即可。

依赖：仅 Python 标准库（tkinter）。Windows 下可把后缀改成 .pyw 隐藏控制台。

代码可自由用于学习/二次开发（MIT）。
"""

import queue
import re
import socket
import struct
import threading
import time
import tkinter as tk
from tkinter import scrolledtext, ttk

# ==========================================================================
# 通用部分
# ==========================================================================

DEFAULT_IP = "192.168.2.148"      # sys-botbase 的 Switch IP
BOTBASE_PORT = 6000               # sys-botbase 默认端口
GDB_PORT = 6543                   # eden/yuzu GDB Stub 默认端口

HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")

__author__ = "露易娘"
__license__ = "MIT"


class LinkError(Exception):
    """连接/协议层面的错误（上层统一捕获后写日志）"""


class LinkBase:
    """两种后端共用的接口：info + 读 + 写 + 指针链解析"""

    name = "链接"

    def __init__(self):
        self.sock = None
        self.lock = threading.Lock()
        self.main = 0
        self.heap = 0
        self.tid = "-"
        self.bid = "-"

    # ---------- 由子类实现 ----------
    def connect(self, *a, **kw):
        raise NotImplementedError

    def read(self, addr, length):
        raise NotImplementedError

    def write(self, addr, data):
        raise NotImplementedError

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.sock = None

    @property
    def connected(self):
        return self.sock is not None

    # ---------- 公用 ----------
    def read_u64(self, addr):
        data = self.read(addr, 8)
        if data is None or len(data) < 8:
            raise LinkError("读 8 字节失败 @0x%X" % addr)
        return int.from_bytes(data, "little")

    @staticmethod
    def split_expr(expr):
        """'[[main+1000]+20]+8' → ['main', '1000', '20', '8']

        也接受 '0x1234ABCD' 这种绝对地址、'main+100' 这种单级偏移。
        """
        s = str(expr).strip().replace(" ", "").replace("0x", "").replace("0X", "")
        if not s:
            raise LinkError("表达式为空")
        s = s.replace("[", "").replace("]", "")
        parts = [p for p in s.split("+") if p]
        if not parts:
            raise LinkError("表达式无法解析")
        return parts

    def resolve(self, expr, trace=None):
        """解析指针链，返回绝对地址；trace 传入 list 时会记录每一跳

        规则：第一个 '[' 之前的部分是起点（main 或绝对地址），
        中间的每一跳都是「读 8 字节指针」，最后一个 +OFF 只是偏移。
        """
        parts = self.split_expr(expr)
        head = parts[0]
        if head.lower() == "main":
            base = self.main
        else:
            try:
                base = int(head, 16)
            except ValueError:
                raise LinkError("起点既不是 main 也不是十六进制地址：%r" % head)
        if not base:
            raise LinkError("main 还没拿到，先连接")
        if len(parts) == 1:          # 纯绝对地址：0x1234ABCD
            return base

        hops = parts[1:-1]
        last = parts[-1]
        note = lambda t: trace.append(t) if isinstance(trace, list) else None

        cur = base
        for off_s in hops:
            off = int(off_s, 16)
            ptr = self.read_u64(cur + off)
            note("  0x%X + 0x%X → 指针 0x%X" % (cur, off, ptr))
            if not ptr:
                raise LinkError("指针链断在 0x%X（读到的指针为 0）" % (cur + off))
            cur = ptr
        try:
            last_off = int(last, 16)
        except ValueError:
            raise LinkError("最后一级偏移不是十六进制：%r" % last)
        addr = cur + last_off
        note("  0x%X + 0x%X = 0x%X" % (cur, last_off, addr))
        return addr


# ==========================================================================
# 后端 1：sys-botbase（Switch 上的文本协议，每行一条命令）
# ==========================================================================

class SysBotLink(LinkBase):
    name = "sys-botbase"

    def connect(self, host, port=BOTBASE_PORT, timeout=4.0):
        self.close()
        try:
            s = socket.create_connection((host, port), timeout=timeout)
        except OSError as e:
            raise LinkError("连不上 %s:%s（%s）" % (host, port, e))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(timeout)
        self.sock = s
        self.host, self.port = host, port

        # 这些命令是 sys-botbase 的标准命令
        self.main = self._int_cmd("getMainNsoBase")
        self.heap = self._int_cmd("getHeapBase")
        self.tid = self._cmd("getTitleID") or "-"
        self.bid = self._cmd("getBuildID") or "-"
        return self

    def _cmd(self, text, expect=True):
        if not self.sock:
            raise LinkError("尚未连接")
        with self.lock:
            try:
                self.sock.sendall((text + "\r\n").encode())
                if not expect:
                    return "SUCCESS"
                return self.sock.recv(4096).decode(errors="ignore").strip()
            except OSError as e:
                raise LinkError("%s 发送失败：%s" % (text.split()[0], e))

    def _int_cmd(self, text):
        r = self._cmd(text)
        if not r or r.startswith("ERROR"):
            raise LinkError("%s 返回异常：%r" % (text, r))
        return int(r.strip()[-12:], 16)

    # peekAbsolute / pokeAbsolute 的 hex 都是“内存顺序”
    def read(self, addr, length):
        r = self._cmd("peekAbsolute 0x%X %d" % (addr, length))
        if not r or r.startswith("ERROR") or not HEX_ONLY.match(r.strip()):
            raise LinkError("读 0x%X 失败：%r" % (addr, r))
        return bytes.fromhex(r.strip())

    def write(self, addr, data):
        data = bytes(data)
        r = self._cmd("pokeAbsolute 0x%X 0x%s" % (addr, data.hex()), expect=False)
        if r != "SUCCESS":
            raise LinkError("写 0x%X 失败：%r" % (addr, r))


# ==========================================================================
# 后端 2：GDB Stub（eden / yuzu 系）
# ==========================================================================

RANGE_RE = re.compile(r"(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)\s+(\S+)(.*)")


class GdbLink(LinkBase):
    name = "GDB Stub"

    def __init__(self):
        LinkBase.__init__(self)
        self.buf = b""
        self.maps = []          # [(start, end, perms, name)]

    # ---------- GDB Remote Serial Protocol ----------
    def connect(self, port=GDB_PORT, host="127.0.0.1", timeout=6.0):
        self.close()
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as e:
            raise LinkError("连不上 %s:%s（模拟器有没有开 GDB Stub？%s）" % (host, port, e))
        self.sock.settimeout(timeout)
        self.timeout = timeout
        self.buf = b""

        self.command("qSupported:multiprocess+;swbreak+;hwbreak+")
        try:
            self.command("?")
        except LinkError:
            pass
        self.continue_()        # Stub 启动时会停在入口，先放行
        self.wait_main()
        self.tid = self._program_id()
        self.bid = self._build_id()
        self.heap = self._heap_base()
        return self

    def _send(self, payload):
        data = payload.encode()
        self.sock.sendall(b"$" + data + b"#%02x" % (sum(data) & 0xFF))

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise LinkError("连接被对端关闭")
        self.buf += chunk

    def _read_packet(self):
        while True:
            while self.buf[:1] in (b"+", b"-"):
                if self.buf[:1] == b"-":
                    raise LinkError("收到 NAK")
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

    def command(self, payload, timeout=None):
        if not self.sock:
            raise LinkError("尚未连接")
        with self.lock:
            old = self.sock.gettimeout()
            if timeout is not None:
                self.sock.settimeout(timeout)
            try:
                self._send(payload)
                return self._read_packet()
            except OSError as e:
                raise LinkError("%s 失败：%s" % (payload.split(",")[0], e))
            finally:
                try:
                    self.sock.settimeout(old)
                except Exception:
                    pass

    def continue_(self):
        """发 c 让模拟器继续运行；运行中没有回包，所以只发不等"""
        with self.lock:
            self._send("c")
            try:
                self.sock.settimeout(0.15)
                self.sock.recv(64)
            except Exception:
                pass
            finally:
                try:
                    self.sock.settimeout(self.timeout)
                except Exception:
                    pass

    def monitor(self, text):
        """qRcmd：eden 的回复是十六进制文本，不是标准 O 包，这里统一解码"""
        r = self.command("qRcmd," + text.encode().hex())
        if r and len(r) % 2 == 0 and HEX_ONLY.match(r):
            try:
                return bytes.fromhex(r).decode("utf-8", "replace")
            except ValueError:
                pass
        return r

    # ---------- 内存 ----------
    def read(self, addr, length, chunk=0x1000):
        out = bytearray()
        done = 0
        while done < length:
            n = min(chunk, length - done)
            r = self.command("m%x,%x" % (addr + done, n))
            if not r or not HEX_ONLY.match(r) or len(r) % 2:
                raise LinkError("读 0x%X 失败：%r" % (addr + done, r))
            out += bytes.fromhex(r)
            done += n
        return bytes(out)

    def write(self, addr, data, chunk=0x400):
        data = bytes(data)
        done = 0
        while done < len(data):
            part = data[done:done + chunk]
            r = self.command("M%x,%x:%s" % (addr + done, len(part), part.hex().upper()))
            if r != "OK":
                raise LinkError("写 0x%X 失败：%r" % (addr + done, r))
            done += len(part)

    # ---------- 找 main ----------
    def mappings(self):
        text = self.monitor("mappings") or ""
        self.maps = []
        for line in text.splitlines():
            m = RANGE_RE.search(line)
            if m:
                self.maps.append((int(m.group(1), 16), int(m.group(2), 16),
                                  m.group(3), m.group(4).strip()))
        return self.maps

    def _libraries(self):
        """标准 GDB 的模块表（eden/yuzu 通常是空的，有就用）"""
        out, offset = [], 0
        for _ in range(32):
            try:
                r = self.command("qXfer:libraries:read::%x,%x" % (offset, 0x2000))
            except Exception:
                break
            if not r:
                break
            tag, data = r[0], r[1:]
            out.append(data)
            offset += len(data)
            if tag == "l":
                break
        xml = "".join(out)
        mods = []
        for m in re.finditer(r"<library\b[^>]*>", xml):
            tag = m.group(0)
            nm = re.search(r'name="([^"]*)"', tag)
            ad = re.search(r'addr="(0x[0-9a-fA-F]+)"', tag)
            if nm and ad:
                mods.append((nm.group(1), int(ad.group(1), 16)))
        return mods

    def wait_main(self, timeout=180.0, interval=1.0):
        """等游戏加载，定位主模块：

        1) 优先 qXfer:libraries（名字里带 main 的）
        2) 否则取「最大的可执行段」——eden/yuzu 里 rtld、系统库段都比游戏 main 小

        这里不依赖任何游戏的地址特征，换游戏也能用。
        """
        end = time.time() + timeout
        last = None
        while time.time() < end:
            try:
                mods = self._libraries()
                for name, base in mods:
                    if "main" in name.lower():
                        self.main = base
                        return base

                maps = self.mappings()
                code = [r for r in maps if "x" in r[2].lower()]
                if code:
                    start, _e, _p, _n = max(code, key=lambda r: r[1] - r[0])
                    self.read(start, 4)          # 能读就说明已映射
                    self.main = start
                    return start
                last = "还没有可执行映射"
            except Exception as e:
                last = e
            time.sleep(interval)
        raise LinkError("等待游戏加载超时（%s）" % last)

    # ---------- 三个信息字段 ----------
    def _program_id(self):
        try:
            m = re.search(r"Program Id:\s*(?:0x)?([0-9A-Fa-f]+)", self.monitor("info") or "")
            if m:
                return m.group(1).lower()
        except Exception:
            pass
        return "-"

    def _rod_range(self):
        """main 后面第一段只读内存（它的末尾放着 GNU build-id note）"""
        maps = self.maps or self.mappings()
        for start, end, perms, _n in sorted(maps, key=lambda r: r[0]):
            if start > self.main and "r" in perms.lower() and "x" not in perms.lower():
                return start, end
        return None

    def _build_id(self):
        """BID：只读段末尾的 GNU note
        结构：04 00 00 00 | 14 00 00 00 | 03 00 00 00 | 'GNU\\0' | 20 字节 build id
        取前 8 字节，和 sys-botbase 的 16 位长度一致。
        """
        try:
            rng = self._rod_range()
            if not rng:
                return "-"
            tail = self.read(rng[1] - 0x1FF, 0x200)
            i = tail.rfind(b"GNU\x00")
            if i >= 4:
                descsz = int.from_bytes(tail[i - 8:i - 4], "little")
                desc = tail[i + 4:i + 4 + min(descsz, 0x20)]
                if desc and any(desc[:8]):
                    return desc[:8].hex().lower()
        except Exception:
            pass
        return "-"

    def _heap_base(self):
        """HEAP：eden 在 info 的 Layout 里直接给出，mappings 里没有"""
        try:
            m = re.search(r"Heap:\s*0x([0-9A-Fa-f]+)", self.monitor("info") or "")
            if m:
                return int(m.group(1), 16)
        except Exception:
            pass
        return 0


# ==========================================================================
# 界面
# ==========================================================================

BG = "#f7f7f7"
CARD = "#ffffff"
FG = "#1f2328"
DIM = "#6b7280"
OK = "#1a7f37"
ERR = "#cf222e"
MONO = ("Consolas", 10)


class DemoApp:
    def __init__(self, root):
        self.root = root
        self.link = None
        self.q = queue.Queue()
        root.title("Switch MemLink Demo · sys-botbase / GDB Stub  by 露易娘")
        root.configure(bg=BG)
        root.geometry("820x620")

        self._build()
        self.root.after(80, self._poll)

    # ---------- 界面 ----------
    def _build(self):
        pad = dict(padx=12, pady=6)

        # 连接区
        box1 = tk.LabelFrame(self.root, text="连接", bg=CARD, fg=FG, padx=10, pady=8)
        box1.pack(fill="x", **pad)

        tk.Label(box1, text="Switch IP", bg=CARD, fg=DIM).pack(side=tk.LEFT)
        self.ip = ttk.Entry(box1, width=15, justify="center")
        self.ip.insert(0, DEFAULT_IP)
        self.ip.pack(side=tk.LEFT, padx=(4, 10))

        self.btn_bot = ttk.Button(box1, text="连接 Switch", command=self.connect_botbase)
        self.btn_bot.pack(side=tk.LEFT)
        self.btn_gdb = ttk.Button(box1, text="连接模拟器", command=self.connect_gdb)
        self.btn_gdb.pack(side=tk.LEFT, padx=6)
        self.btn_close = ttk.Button(box1, text="断开", state="disabled", command=self.disconnect)
        self.btn_close.pack(side=tk.LEFT)

        tk.Label(box1, text="sys-botbase: %d   GDB: %d" % (BOTBASE_PORT, GDB_PORT),
                 bg=CARD, fg=DIM).pack(side=tk.RIGHT)

        # 信息区
        box2 = tk.LabelFrame(self.root, text="信息", bg=CARD, fg=FG, padx=10, pady=8)
        box2.pack(fill="x", **pad)
        self.info = {}
        cols = [("TID", 20), ("BID", 20), ("MAIN", 14), ("HEAP", 14)]
        for i, (cap, w) in enumerate(cols):
            tk.Label(box2, text=cap, bg=CARD, fg=DIM).grid(row=0, column=i, sticky="w", padx=(0, 6))
            v = tk.Label(box2, text="-", bg=CARD, fg=FG, font=MONO, width=w, anchor="w")
            v.grid(row=1, column=i, sticky="w", padx=(0, 14))
            box2.columnconfigure(i, weight=1 if i == len(cols) - 1 else 0)
            self.info[cap] = v

        # 指针 / 读写区
        box3 = tk.LabelFrame(self.root, text="指针读写", bg=CARD, fg=FG, padx=10, pady=8)
        box3.pack(fill="x", **pad)

        row1 = tk.Frame(box3, bg=CARD)
        row1.pack(fill="x")
        tk.Label(row1, text="表达式", bg=CARD, fg=DIM).pack(side=tk.LEFT)
        self.expr = ttk.Entry(row1, font=MONO)
        # 示例指针（换游戏时改这里或直接在界面里输入）
        self.expr.insert(0, "[[main+041F8688]+4AD0]+AC")
        self.expr.pack(side=tk.LEFT, fill="x", expand=True, padx=6)
        tk.Label(row1, text="字节", bg=CARD, fg=DIM).pack(side=tk.LEFT)
        self.size = ttk.Combobox(row1, width=4, values=("1", "2", "4", "8"), state="readonly")
        self.size.set("4")
        self.size.pack(side=tk.LEFT, padx=4)

        row2 = tk.Frame(box3, bg=CARD)
        row2.pack(fill="x", pady=(6, 0))
        ttk.Button(row2, text="解析地址", command=self.do_resolve).pack(side=tk.LEFT)
        ttk.Button(row2, text="读取", command=self.do_read).pack(side=tk.LEFT, padx=6)
        tk.Label(row2, text="写入值", bg=CARD, fg=DIM).pack(side=tk.LEFT, padx=(12, 2))
        self.value = ttk.Entry(row2, width=22, font=MONO)
        self.value.insert(0, "0x00000000")
        self.value.pack(side=tk.LEFT)
        ttk.Button(row2, text="写入", command=self.do_write).pack(side=tk.LEFT, padx=6)

        tk.Label(box3, text="支持写法：main+OFF   0x绝对地址   [[main+OFF]+OFF]+OFF",
                 bg=CARD, fg=DIM).pack(fill="x", pady=(6, 0))

        self.result = tk.Label(box3, text="地址：-", bg=CARD, fg=DIM, font=MONO, anchor="w")
        self.result.pack(fill="x", pady=(2, 0))

        # 日志
        box4 = tk.LabelFrame(self.root, text="日志", bg=CARD, fg=FG, padx=8, pady=6)
        box4.pack(fill="both", expand=True, **pad)
        self.logw = scrolledtext.ScrolledText(box4, height=12, font=MONO, state="disabled",
                                              bg="#0f1115", fg="#d7dae0", insertbackground="#fff")
        self.logw.pack(fill="both", expand=True)
        self.logw.tag_config("ok", foreground="#7ee787")
        self.logw.tag_config("err", foreground="#ff7b72")
        self.logw.tag_config("dim", foreground="#9aa4b2")

        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=12, pady=(0, 6))
        self.status = tk.Label(bar, text="未连接", bg=BG, fg=DIM, anchor="w")
        self.status.pack(side=tk.LEFT)
        ttk.Button(bar, text="清空日志", command=self.clear_log).pack(side=tk.RIGHT)

    # ---------- 日志 / 线程 ----------
    def log(self, text, tag=None):
        self.logw.config(state="normal")
        self.logw.insert("end", time.strftime("[%H:%M:%S] ") + text + "\n", tag or ())
        self.logw.see("end")
        self.logw.config(state="disabled")

    def clear_log(self):
        self.logw.config(state="normal")
        self.logw.delete("1.0", "end")
        self.logw.config(state="disabled")

    def _run(self, fn, busy="处理中…"):
        """把耗时操作丢到后台线程，界面不假死"""
        self.status.config(text=busy, fg=DIM)

        def work():
            try:
                fn()
            except Exception as e:      # 统一在这里兜底
                msg = str(e) or e.__class__.__name__
                self.q.put(("log", "× " + msg, "err"))
                self.q.put(("status", "失败：" + msg, ERR))

        threading.Thread(target=work, daemon=True).start()

    def _poll(self):
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    self.log(*rest)
                elif kind == "status":
                    self.status.config(text=rest[0], fg=rest[1])
                elif kind == "info":
                    for k, v in rest[0].items():
                        self.info[k].config(text=str(v))
                elif kind == "result":
                    self.result.config(text=rest[0], fg=rest[1])
                elif kind == "buttons":
                    self._set_buttons(rest[0])
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    # ---------- 连接 ----------
    def _set_buttons(self, state):
        for b, on in ((self.btn_bot, state != "connected"),
                      (self.btn_gdb, state != "connected"),
                      (self.btn_close, state == "connected")):
            b.config(state="normal" if on else "disabled")

    def _after_connect(self, link):
        """在后台线程里调用：只往队列投递，不直接操作 Tk 控件"""
        self.link = link
        self.q.put(("buttons", "connected"))
        self.q.put(("log", "已连接 %s" % link.name, "ok"))
        self.q.put(("log", "  TID  = %s" % link.tid))
        self.q.put(("log", "  BID  = %s" % link.bid))
        self.q.put(("log", "  MAIN = 0x%X" % link.main))
        self.q.put(("log", "  HEAP = 0x%X" % link.heap))
        info = {"TID": link.tid, "BID": link.bid, "MAIN": "0x%X" % link.main,
                "HEAP": "0x%X" % link.heap if link.heap else "-"}
        self.q.put(("info", info))
        self.q.put(("status", "已连接 %s" % link.name, OK))

    def connect_botbase(self):
        if self.link:
            return
        host = self.ip.get().strip()

        def work():
            self.q.put(("log", "正在连接 sys-botbase %s:%d …" % (host, BOTBASE_PORT), "dim"))
            link = SysBotLink().connect(host, BOTBASE_PORT)
            self._after_connect(link)

        self._run(work, "正在连接 sys-botbase…")

    def connect_gdb(self):
        if self.link:
            return

        def work():
            self.q.put(("log", "正在连接模拟器 GDB 127.0.0.1:%d …" % GDB_PORT, "dim"))
            link = GdbLink().connect(GDB_PORT)
            self._after_connect(link)

        self._run(work, "正在连接模拟器 GDB（等待游戏加载）…")

    def disconnect(self):
        if self.link:
            self.link.close()
            self.link = None
        self._set_buttons("idle")
        for v in self.info.values():
            v.config(text="-")
        self.result.config(text="地址：-")
        self.log("已断开", "dim")
        self.status.config(text="未连接", fg=DIM)

    def _need_link(self):
        if not self.link:
            self.log("请先连接", "err")
            return False
        return True

    # ---------- 指针 / 读写 ----------
    def _expr(self):
        return self.expr.get().strip()

    def do_resolve(self):
        if not self._need_link():
            return
        expr = self._expr()
        link = self.link

        def work():
            trace = []
            try:
                addr = link.resolve(expr, trace)
            except LinkError as e:
                for t in trace:
                    self.q.put(("log", t, "dim"))
                self.q.put(("log", "解析失败：%s" % e, "err"))
                return
            for t in trace:
                self.q.put(("log", t, "dim"))
            self.q.put(("log", "%s → 0x%X" % (expr, addr), "ok"))
            self.q.put(("status", "地址 0x%X" % addr, OK))

        self._run(work, "解析中…")

    def do_read(self):
        if not self._need_link():
            return
        expr, size = self._expr(), int(self.size.get())
        link = self.link

        def work():
            addr = link.resolve(expr)
            data = link.read(addr, size)
            val = int.from_bytes(data, "little")
            text = data.decode("ascii", "replace")
            printable = "".join(c if 32 <= ord(c) < 127 else "." for c in text)
            msg = "读 0x%X [%d] = %s | 整数 %d | ASCII %s" % (
                addr, size, data.hex(" ").upper(), val, printable)
            self.q.put(("log", msg, "ok"))
            self.q.put(("status", "0x%X = %s" % (addr, data.hex(" ").upper()), OK))
            # 主界面回显
            self.q.put(("result", "地址 0x%X   HEX %s   整数 %d   ASCII %s"
                        % (addr, data.hex(" ").upper(), val, printable), FG))

        self._run(work, "读取中…")

    def do_write(self):
        if not self._need_link():
            return
        expr, size = self._expr(), int(self.size.get())
        raw = self.value.get().strip()
        link = self.link

        def work():
            try:
                num = int(raw, 0) if raw.lower().startswith("0x") else int(raw, 10)
            except ValueError:
                self.q.put(("log", "写入值必须是十进制或 0x 开头：%r" % raw, "err"))
                return
            if num < 0 or num >= (1 << (size * 8)):
                self.q.put(("log", "值超出 %d 字节范围（0 ~ %d）" % (size, (1 << (size * 8)) - 1), "err"))
                return
            addr = link.resolve(expr)
            data = num.to_bytes(size, "little")
            link.write(addr, data)
            back = link.read(addr, size)
            ok = back == data
            self.q.put(("log", "写 0x%X ← %s  回读 %s  %s"
                        % (addr, data.hex(" ").upper(), back.hex(" ").upper(),
                           "OK" if ok else "不一致"), "ok" if ok else "err"))
            self.q.put(("status", "写入%s" % ("成功" if ok else "后校验失败"), OK if ok else ERR))

        self._run(work, "写入中…")


def main():
    root = tk.Tk()
    DemoApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
