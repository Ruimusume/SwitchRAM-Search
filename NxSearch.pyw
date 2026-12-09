#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NxSearch.pyw —— Noexes 客户端：数值搜索 / 指针回溯 / 金手指生成（单文件，不依赖任何外部模块）

为什么是单文件：之前拆成 noexes_link/noexes_dump 两个模块，被清理掉之后就打不开了。

大致分工：
  1. 搜索：QueryMemMulti 枚举真实可读段，段内分段 READ，只找已知数值；
  2. 指针：0x19 DumpPtr 流式建反向索引 → BFS 追链 → 按当前内存验落地；
  3. 金手指：链 → Atmosphere 代码（58/78/6x 型），可导出，也能临时写进内存试。

协议全部来自 JNoExsClient v1.1.3 的字节码：
  READ(6): 地址 long + 长度 int → Result(attached) → 循环[Result + flag(u8) + len(u32)
           + (flag ? pos(u32)+RLE : 原始)] → 收尾 Result
  QUERY_MULTI(13): 地址 + 条数 → 每条 28 字节(addr,size,type,perm,Result) → 收尾 Result
  main/heap: cs=[CODE_STATIC(3) 且 perm==5]；len==1→main=cs[0]；否则 rtld=cs[0], main=cs[1]
"""

import bisect
import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from array import array
import tkinter as tk
import webbrowser
from tkinter import ttk, messagebox, filedialog

APP_NAME = "Switch RAM Search for Noexes"
APP_VER = "1.0.2"

# ====================================================================== 协议
PORT = 7331
GECKO = 8192
CMD_STATUS, CMD_POKE8, CMD_POKE16, CMD_POKE32, CMD_POKE64 = 1, 2, 3, 4, 5
CMD_READ, CMD_WRITE, CMD_CONTINUE, CMD_PAUSE, CMD_ATTACH = 6, 7, 8, 9, 10
CMD_DETACH, CMD_QUERY, CMD_QUERY_MULTI, CMD_CURRENT_PID = 11, 12, 13, 14
CMD_ATTACHED_PID, CMD_PIDS, CMD_TITLEID, CMD_DISCONNECT = 15, 16, 17, 18
CMD_DUMP_PTR = 0x19              # 指针对 dump（5 连发换 32 字节头，然后逐块要）
GAP_TYPES = (0x00, 0x10)
TYPE_RESERVED = 0x10

if getattr(sys, "frozen", False):      # 打包成 exe 后：配置/历史放在 exe 旁边
    HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
CONF = os.path.join(HERE, "config.json")


def resource_path(rel):
    """打包后优先用 exe 里内嵌的资源，否则用脚本旁边的文件。"""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, rel)
        if os.path.exists(p):
            return p
    return os.path.join(HERE, rel)


DEFAULT_IP = "192.168.0.0"
PTRDIR = os.path.join(HERE, "ptr")      # 搜索历史：每个游戏一份，自动追加
READ_CHUNK = 0x200000
# 指针扫描默认参数（对齐 Breeze：search_range / last_range / num_offsets / depth）
PTR_DEPTH, PTR_RANGE, PTR_LAST = 4, 0x2000, 0x100
PTR_NUM, PTR_MAXNODE = 8, 10000
PTR_BUDGET, PTR_CHAINS = 120, 50
TAB_PINK = "#FF346F"            # 选中页签 / 列表选中的主色（统一色系）
PTR_SHOW = 20000                 # 表里最多画多少行（数据本身不限）
PTR_CHAIN_MAX = 200000           # “全部”时的内部硬上限，防止真炸
TYPES = {"1 字节": 1, "2 字节": 2, "4 字节": 4, "8 字节": 8}
FLOAT_TYPES = {"单浮点(4)": 4, "双浮点(8)": 8}
TYPES.update(FLOAT_TYPES)          # 尺寸统一，值类型另判
TYPE_CODES = {"1 字节": "u8", "2 字节": "u16", "4 字节": "u32",
              "8 字节": "u64", "单浮点(4)": "f32", "双浮点(8)": "f64"}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
C_EQ, C_GT, C_LT, C_BTW = "等于", "大于", "小于", "介于"
C_NE, C_GE, C_LE = "不等于", "大于等于", "小于等于"
C_SAME, C_DIFF, C_INC, C_DEC = "未改变", "已改变", "增加", "减少"
CONDS = [C_EQ, C_NE, C_GT, C_GE, C_LT, C_LE, C_BTW,
         C_SAME, C_DIFF, C_INC, C_DEC]
CHANGE_CONDS = (C_SAME, C_DIFF, C_INC, C_DEC)
MONO = ("Consolas", 9)
SEL_BG = "#2f5d9e"
FLASH_SEC = 1.5                  # 变化高亮保留多久
ADDR_W = 10                      # 地址列定宽（Switch 地址是 40 位，10 个十六进制位）
HEX_START = ADDR_W + 2
HEX_WIDTH = 47
HEX_END = HEX_START + HEX_WIDTH
ASC_START = HEX_END + 3


def hex_head(base=0, big=False):
    """列头跟着起始地址的末位走：跳 0x0C 时第一列就显示 0C。
    前缀用 ASCII "ADDR" 而不是「地址」，否则 CJK 在等宽字体里宽度不等于 8 个 ASCII，会错位。
    大端视图下每行的字节按地址倒序显示，列头跟着倒（第一列 = 行末地址）。
    """
    low = base & 0xF
    if big:
        cols = " ".join("%02X" % ((low + 15 - i) & 0xF) for i in range(16))
    else:
        cols = " ".join("%02X" % ((low + i) & 0xF) for i in range(16))
    return "ADDR".ljust(ADDR_W) + "  " + cols + "   ASCII"


class Tip(object):
    """鼠标悬停显示一行说明。"""

    def __init__(self, widget, text):
        self.w = widget
        self.text = text
        self.tip = None
        widget.bind("<Enter>", self.show, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def show(self, ev=None):
        if self.tip or not self.text:
            return
        x = self.w.winfo_rootx() + 10
        y = self.w.winfo_rooty() + self.w.winfo_height() + 4
        self.tip = tk.Toplevel(self.w)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry("+%d+%d" % (x, y))
        tk.Label(self.tip, text=self.text, background="#ffffe0",
                 relief="solid", borderwidth=1,
                 font=("Microsoft YaHei UI", 9)).pack()

    def hide(self, ev=None):
        if self.tip:
            self.tip.destroy()
            self.tip = None


class PtrExpr(object):
    """解析 [[main+041F8688]+4AD0]+867C8 这种多级指针表达式。

    规则（与 CE / JNoExs 一致）：
      main / heap      模块基址
      041F8688         没有 0x 也当十六进制
      [X]              在 X 处读 8 字节当作下一级地址
      + / -            偏移
    """

    def __init__(self, text, read64, symbols):
        self.t = "".join(text.split())
        self.i = 0
        self.read64 = read64
        self.symbols = symbols
        self.depth = 0

    def parse(self):
        if not self.t:
            raise ValueError("空表达式")
        v = self.value()
        if self.i < len(self.t):
            raise ValueError("多余的字符：%r" % self.t[self.i:])
        return v

    def value(self):
        v = self.term()
        while self.i < len(self.t) and self.t[self.i] in "+-":
            op = self.t[self.i]
            self.i += 1
            n = self.atom()
            v = v + n if op == "+" else v - n
        return v

    def term(self):
        if self.i >= len(self.t):
            raise ValueError("表达式不完整")
        if self.t[self.i] == "[":
            self.i += 1
            inner = self.value()
            if self.i >= len(self.t) or self.t[self.i] != "]":
                raise ValueError("缺少 ]")
            self.i += 1
            if not inner:
                raise ValueError("指针为空（0）")
            self.depth += 1
            v = self.read64(inner)
            if not v:
                raise ValueError("第 %d 级指针读到 0（地址 0x%X）" % (self.depth, inner))
            return v
        return self.atom()

    def atom(self):
        start = self.i
        while self.i < len(self.t) and (self.t[self.i].isalnum() or self.t[self.i] in "_."):
            self.i += 1
        tok = self.t[start:self.i]
        if not tok:
            raise ValueError("缺少数值")
        low = tok.lower()
        if low in self.symbols:
            return self.symbols[low]
        try:
            return int(tok, 16)
        except ValueError:
            raise ValueError("不认识的符号：%s（只支持 main / heap 和十六进制数）" % tok)


def load_conf():
    try:
        with open(CONF, encoding="utf-8") as fp:
            d = json.load(fp)
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def save_conf(d):
    try:
        with open(CONF, "w", encoding="utf-8") as fp:
            json.dump(d, fp, ensure_ascii=False, indent=2)
    except OSError:
        pass


def mb(n):
    return "%.1f MB" % (n / (1 << 20)) if n >= (1 << 20) else "%d KB" % (n / 1024)


def pack(v, size):
    return struct.pack({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size],
                       v & ((1 << (size * 8)) - 1))


def unpack(raw, size):
    return struct.unpack({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size], raw[:size])[0]


def pack_e(v, size, big=False):
    """按指定端序打包整数（Switch 本体是小端）。"""
    fmt = ">" if big else "<"
    return struct.pack(fmt + {1: "B", 2: "H", 4: "I", 8: "Q"}[size],
                       v & ((1 << (size * 8)) - 1))


def unpack_e(raw, size, big=False):
    fmt = ">" if big else "<"
    return struct.unpack(fmt + {1: "B", 2: "H", 4: "I", 8: "Q"}[size], raw[:size])[0]


def pack_val(v, size, is_float=False):
    if is_float:
        return struct.pack("<f" if size == 4 else "<d", float(v))
    return pack(v, size)


def unpack_val(raw, size, is_float=False):
    if is_float:
        return struct.unpack("<f" if size == 4 else "<d", raw[:size])[0]
    return unpack(raw, size)


def fmt_val(raw, size, is_float=False):
    v = unpack_val(raw, size, is_float)
    return ("%.6g" % v) if is_float else str(v)


def hexs(v, size):
    """带 0x 前缀，按类型宽度补零。"""
    return "0x%0*X" % (size * 2, v)


def hexs_plain(v, size):
    """不带 0x 前缀的十六进制（表格里显示用）。"""
    return "%0*X" % (size * 2, v)


def fmt_addr(a):
    """地址固定 10 位十六进制（Switch 地址是 40 位）。"""
    return "0x%010X" % a


def addr_plain(a):
    """不带 0x 的地址，用于表格显示。"""
    return "%010X" % a


MTYPE = {0x00: "未映射", 0x01: "IO", 0x02: "Normal", 0x03: "Code", 0x04: "CodeMut",
         0x05: "Heap", 0x06: "共享", 0x07: "Weird", 0x08: "模组代码", 0x09: "模组数据",
         0x0A: "IpcBuf0", 0x0B: "映射内存", 0x0C: "TLS", 0x0D: "隔离传递",
         0x0E: "传递", 0x0F: "进程", 0x10: "保留", 0x11: "IpcBuf1",
         0x12: "IpcBuf3", 0x13: "内核栈", 0x14: "只读代码", 0x15: "可写代码"}

# 照 JNoExs 的 RangeType 枚举：ALL / RANGE / RANGE2 / HEAP / TLS
SC_ALL = "全部可读写"
SC_RANGE = "范围"
SC_MAINHEAP = "Main 和 Heap 范围"
SC_HEAP = "Heap"
SC_TLS = "线程本地存储"
SCOPES = [SC_ALL, SC_RANGE, SC_MAINHEAP, SC_HEAP, SC_TLS]


def type_name(t):
    return MTYPE.get(t, "0x%X" % t)


def perm_name(p):
    return ("R" if p & 1 else "-") + ("W" if p & 2 else "-") + ("X" if p & 4 else "-")


def merge_ranges(ws):
    """合并重叠/相邻区间。"""
    out = []
    for a, b in sorted(ws):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def _atomic(fn):
    """串行化一次完整的 Noexes 请求。

    服务端对一条连接是「一命令一应答」的串行状态机，客户端也只有一个 socket
    和一份接收缓冲。两个线程同时进来 -> 字节流互相插队，双方都拿到垃圾
    （表现就是 0xD401 / RLE 长度不符 / 搜索被中止）。
    加锁后内存页只需等当前那个 1 MB 块读完（约 0.2 秒）就能插进来，
    两边可以同时用。
    """
    def wrap(self, *a, **kw):
        with self.lock:
            if self.broken and fn.__name__ not in ("close", "reconnect"):
                self.broken = False          # 先清标志，否则 reconnect 内部的 attach 会递归
                try:
                    self.reconnect()
                except (NxError, OSError):
                    self.broken = True
            try:
                return fn(self, *a, **kw)
            except OSError:
                self.broken = True
                raise
    wrap.__name__ = fn.__name__
    wrap.__doc__ = fn.__doc__
    return wrap


class NxError(Exception):
    def __init__(self, msg, rc=None):
        Exception.__init__(self, msg)
        self.rc = rc


class Region(object):
    __slots__ = ("addr", "size", "type", "perm")

    def __init__(self, addr, size, type_, perm):
        self.addr, self.size, self.type, self.perm = addr, size, type_, perm

    @property
    def end(self):
        return self.addr + self.size

    @property
    def readable(self):
        return bool(self.perm & 1)


class Nx(object):
    def __init__(self, host, port=PORT, timeout=20.0):
        try:
            self.sock = socket.create_connection((host, port), timeout=5.0)
        except OSError as e:
            raise NxError("连不上 %s:%d（%s）。检查 Noexes 是否在跑、JNoexs 是否关掉"
                          % (host, port, e))
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock.settimeout(timeout)
        self.host, self.port = host, port
        self.buf = bytearray()
        self.pos = 0
        self._pid = 0
        self.running = False
        self.aligned = True
        self.diag = []
        self.lock = threading.RLock()
        self.broken = False
        self.tid = 0

    # ---- 基础收发
    @_atomic
    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    @_atomic
    def reconnect(self):
        self.close()
        self.sock = socket.create_connection((self.host, self.port), timeout=5.0)
        self.sock.settimeout(20.0)
        self.buf = bytearray()
        self.pos = 0
        if self._pid:
            rc = self.attach(self._pid)
            if rc:
                raise NxError("重连后 ATTACH 失败：rc=0x%X" % rc)
            if self.running:
                self.resume()

    def _send(self, b):
        self.sock.sendall(b)

    def _fill(self, need):
        want = max(65536, need - (len(self.buf) - self.pos))
        while True:
            c = self.sock.recv(want)
            if not c:
                raise NxError("服务端关闭了连接")
            self.buf += c
            if len(self.buf) - self.pos >= need:
                return
            want = 65536

    @_atomic
    def _drain(self, wait=0.25):
        """把 socket 里已经到达的垃圾字节吃干净（dump 结束后会多出几条 STATUS 应答）。

        DumpPtr 的收尾阶段，客户端多发的那几个 0x01 会被服务端当成 STATUS 处理，
        于是在最后 4 字节 rc 之后还留着 8 字节应答。只要留下一字节，后面所有
        READ/WRITE 都会整体错位，所以收完 rc 必须排空。
        """
        old = self.sock.gettimeout()
        self.sock.settimeout(wait)
        try:
            while True:
                if not self.sock.recv(65536):
                    break
        except OSError:
            pass
        finally:
            try:
                self.sock.settimeout(old)
            except OSError:
                pass
        self.buf = bytearray()
        self.pos = 0

    def _take(self, n):
        """返回 buf 中 n 字节的起始下标（调用后 pos 已前进）。

        关键：压实必须发生在计算 s 之前。旧写法先取 s 再 `del buf[:pos]`，
        返回的 s 已经过期，`_bytes` 会切到错位/空数据，进而以为还要再读
        —— 表现为每累计约 1 MB 就卡死/数据错位。这就是“扫到一半中断”的真因。
        """
        if self.pos and (len(self.buf) - self.pos < n or self.pos > (1 << 20)):
            del self.buf[:self.pos]
            self.pos = 0
        if len(self.buf) < n:
            self._fill(n)
        s = self.pos
        self.pos += n
        return s

    def _bytes(self, n):
        s = self._take(n)
        return bytes(self.buf[s:s + n])

    def _u8(self):
        return self._bytes(1)[0]

    def _u32(self):
        return struct.unpack("<I", self._bytes(4))[0]

    def _u64(self):
        return struct.unpack("<Q", self._bytes(8))[0]

    @staticmethod
    def rc_text(rc):
        # libnx: MAKERESULT(module, desc) = (module << 9) | desc
        return "0x%08X（module=%d desc=%d）" % (rc, (rc >> 9) & 0x1FF, rc & 0x1FF)

    # ---- 状态 / 进程
    @_atomic
    def status(self):
        self._send(bytes([CMD_STATUS]))
        st = self._u8()
        self._bytes(3)
        self._u32()
        return st

    @_atomic
    def current_pid(self):
        self._send(bytes([CMD_CURRENT_PID]))
        pid = self._u64()
        rc = self._u32()
        return pid, rc

    @_atomic
    def titleid(self, pid):
        self._send(bytes([CMD_TITLEID]) + struct.pack("<Q", pid))
        tid = self._u64()
        rc = self._u32()
        return tid, rc

    @_atomic
    def attach(self, pid):
        self._send(bytes([CMD_ATTACH]) + struct.pack("<Q", pid))
        rc = self._u32()
        if rc == 0:
            self._pid = pid
        return rc

    @_atomic
    def attached_pid(self):
        """服务端当前附加的是谁（0 = 没附加）。0x0F → u64 pid + Result。"""
        self._send(bytes([CMD_ATTACHED_PID]))
        pid = self._u64()
        return pid, self._u32()

    @_atomic
    def detach(self):
        self._send(bytes([CMD_DETACH]))
        return self._u32()

    @_atomic
    def pause(self):
        self._send(bytes([CMD_PAUSE]))
        rc = self._u32()
        if rc == 0:
            self.running = False
        return rc

    @_atomic
    def resume(self):
        self._send(bytes([CMD_CONTINUE]))
        rc = self._u32()
        if rc == 0:
            self.running = True
        return rc

    # ---- 映射
    @_atomic
    def regions(self, addr=0, count=1024):
        self._send(bytes([CMD_QUERY_MULTI]) + struct.pack("<QI", addr, count))
        out = []
        pos = addr
        n = 0
        while n < count:
            a, sz, t, p, rc = struct.unpack("<QQIII", self._bytes(28))
            n += 1
            if rc:
                break
            if t == TYPE_RESERVED:
                if sz:
                    pos = a + sz
                break
            if sz == 0:
                continue
            if t not in GAP_TYPES:
                out.append(Region(a, sz, t, p))
            pos = a + sz
        self._u32()
        return out, pos

    @_atomic
    def all_regions(self, start=0, end=0x8000000000, limit=200000):
        out, pos = [], start
        while pos < end and len(out) < limit:
            got, nxt = self.regions(pos, 1024)
            if nxt <= pos:
                break
            out.extend(got)
            pos = nxt
        return out

    # ---- 读
    @staticmethod
    def _rle(pairs, n):
        out = bytearray()
        for i in range(0, len(pairs) - 1, 2):
            out += bytes((pairs[i],)) * pairs[i + 1]
        if len(out) != n:
            raise NxError("RLE 长度不符：%d != %d" % (len(out), n))
        return bytes(out)

    @_atomic
    def read(self, addr, size, strict=False):
        """读 addr 起 size 字节，返回 (data, err)。

        服务端 readmem 的真实行为（commands.cpp::_readmem）：
            收 Result(attached)
            每 8 KB 一块：[Result(该块) + flag(u8) + len(u32) (+ pos(u32) + RLE)]
            收尾 Result
        任何一块失败，服务端立刻 break，只补一个收尾 Result。
        所以「出错」和「正常结束」两条路都必须把收尾 Result 吃掉，
        否则整条字节流错位，之后所有 rc / 长度都会变成垃圾
        —— 这就是之前「RLE 长度不符：得到 0」和「rc=0xD401」的真正来源。

        err == 0 表示完整读回；err != 0 时 data 是失败点之前的有效字节。
        """
        if not (0 <= addr < (1 << 64)):
            raise NxError("READ 地址越界：0x%X" % addr)
        self._send(bytes([CMD_READ]) + struct.pack("<QI", addr, size & 0xFFFFFFFF))
        rc = self._u32()
        if rc:
            self._u32()                    # 前置失败也要吃掉收尾 Result
            if strict:
                raise NxError("READ 前置失败：rc=%s" % self.rc_text(rc), rc)
            return b"", rc
        out = bytearray()
        got = 0
        err = 0
        while got < size:
            rc = self._u32()
            if rc:                         # 这块读不到（空洞 / 进程状态变了）
                self._u32()
                err = rc
                break
            flag = self._u8()
            ln = self._u32()
            if flag:
                pos = self._u32()
                data = self._rle(self._bytes(pos), ln)
            else:
                data = self._bytes(ln)
            out += data
            got += len(data)
        else:
            self._u32()                    # 正常结束的收尾 Result
        return bytes(out), err

    @_atomic
    def build_id(self, start, end, chunk=0x200000, stop=None):
        """在 main 模块里找 GNU build-id note，返回 40 位十六进制 BID；找不到返回 ""。

        note 的固定头：namesz=4、descsz=0x14、type=3、name='GNU\\0'，
        紧跟 20 字节就是 build id —— 和 Atmosphere 拿来拼 cheats/<bid>.txt 的是同一个值。
        """
        pat = b"\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00"
        keep = len(pat) + 20 - 1
        addr, tail = start, b""
        while addr < end:
            if stop and stop():
                return ""
            n = min(chunk, end - addr)
            data, err = self.read(addr, n)
            data = data or b""
            buf = tail + data
            i = buf.find(pat)
            while i >= 0:
                if i + len(pat) + 20 <= len(buf):
                    bid = buf[i + len(pat):i + len(pat) + 20]
                    if any(bid):
                        return bid.hex().upper()
                i = buf.find(pat, i + 1)
            if err:                          # 读失败：出错前读到的那段已经搜过，接着往下走
                if data:
                    addr += len(data)
                    tail = b""
                else:
                    addr += n
                    tail = b""
                continue
            tail = buf[-keep:]
            addr += n
        return ""

    def read_spans(self, addrs, size, window=0x1000, progress=None):
        out = {}
        pending = sorted(set(addrs))
        i = 0
        while i < len(pending):
            lo = pending[i]
            j = i + 1
            while j < len(pending) and pending[j] + size - lo <= window:
                j += 1
            span = pending[j - 1] + size - lo
            data, err = self.read(lo, span)
            if not err:
                for a in pending[i:j]:
                    off = a - lo
                    out[a] = data[off:off + size] if off + size <= len(data) else None
            else:
                for a in pending[i:j]:
                    d, e = self.read(a, size)
                    out[a] = None if e or len(d) < size else d
            i = j
            if progress:
                progress(i, len(pending))
        return out

    @_atomic
    def dump_ptr(self, on_block=None, progress=None, stop=None):
        """0x19 DumpPtr：要主机把“指针对”推回来，不落盘。

        协议（来自 PointerSearcher-SE 的 C# 客户端，已真机验证过格式）：
            发 5 个 0x19 → 收 32 字节 = main 起止 + heap 起止（4×u64）
            然后每轮：发 0x01（不中断）或 0x00（中断）→ 收 u32 压缩长度
                      → 长度 > 0 时收压缩块，解开是 8 字节对齐的 16 字节对
                      → 长度 <= 0 表示这一段结束
            第一段是源在 main 的对，第二段是源在 heap 的对；最后收尾 4 字节 rc
        """
        self._send(bytes([CMD_DUMP_PTR]) * 5)
        main_s, main_e, heap_s, heap_e = struct.unpack("<4Q", self._bytes(32))
        total = 0
        aborted = False
        for phase in (0, 1):
            if phase == 1 and aborted:
                break
            while True:
                if stop and stop():
                    aborted = True
                    self._send(b"\x00")
                else:
                    self._send(b"\x01")
                ln = struct.unpack("<i", self._bytes(4))[0]
                if ln <= 0:
                    break
                block = lz_uncompress(self._bytes(ln))
                total += len(block)
                if on_block:
                    on_block(block, phase)
                if progress:
                    progress(total, phase, aborted)
        rc = self._u32()
        self._drain()
        return main_s, main_e, heap_s, heap_e, total, rc

    # ---- 写
    @_atomic
    def write(self, addr, data):
        data = bytes(data)
        n = len(data)
        self._send(bytes([CMD_WRITE]) + struct.pack("<QI", addr, n))
        rc = self._u32()
        if rc:
            self._u32()
            raise NxError("WRITE 前置失败：rc=%s" % self.rc_text(rc), rc)
        for off in range(0, n, GECKO):
            self._send(data[off:off + GECKO])
        self._u32()

    @_atomic
    def poke(self, addr, value, size):
        cmd = {1: CMD_POKE8, 2: CMD_POKE16, 4: CMD_POKE32, 8: CMD_POKE64}[size]
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]
        self._send(bytes([cmd]) + struct.pack("<Q", addr) + struct.pack(fmt, value))
        rc = self._u32()
        if rc:
            raise NxError("POKE 失败：rc=%s" % self.rc_text(rc), rc)

    # ---- 附加
    @_atomic
    def prepare(self, resume=True):
        self.diag = diag = []
        pid, rc = self.current_pid()
        diag.append("当前游戏 pid=0x%X" % pid)
        if not pid:
            raise NxError("没有正在运行的游戏")
        self.tid = 0
        try:
            self.tid = self.titleid(pid)[0]
            diag.append("TID=%016X" % self.tid)
        except NxError:
            diag.append("TID 读取失败")
        rc = self.attach(pid)
        diag.append("ATTACH 0x%X → %s" % (pid, "0" if not rc else self.rc_text(rc)))
        if rc:
            # 最常见的失败：上一次会话没脱离，服务端还挂着一个 handle（游戏重启后
            # 旧 handle 还在，就会导致新进程根本附加不上）。先脱离再试一次。
            try:
                held, _ = self.attached_pid()
            except (NxError, OSError):
                held = 0
            diag.append("服务端当前附加 pid=0x%X" % held)
            if held:
                self.detach()
                rc = self.attach(pid)
                diag.append("先脱离 0x%X 再试 → %s"
                            % (held, "0" if not rc else self.rc_text(rc)))
        if rc:
            raise NxError("ATTACH 失败\n" + "\n".join(diag))
        regs = self.all_regions()
        diag.append("枚举到 %d 段映射" % len(regs))
        cs = [r for r in regs if r.type == 0x03 and r.perm == 5]
        if len(cs) == 1:
            self.main_addr = cs[0].addr
        elif cs:
            self.main_addr = cs[1].addr
        else:
            self.main_addr = 0
        self.heap_addr = next((r.addr for r in regs if r.type == 0x05), 0)
        if resume:
            self.resume()
        return pid, regs


# ====================================================================== 搜索
def iter_blocks(n, a, b, stop=None):
    """按块读 [a, b)：正常 1 MB 一块，碰到读不到的页就降到 4 KB 摸清楚再跳过。

    yield (地址, 数据)，保证数据一定是从该地址开始的连续有效字节，
    而且整条字节流不会因为失败而错位（read() 已经把收尾 Result 吃干净了）。
    """
    addr = a
    chunk = READ_CHUNK
    while addr < b:
        if stop and stop():
            return
        k = min(chunk, b - addr)
        data, err = n.read(addr, k)
        if data:
            yield addr, data
            addr += len(data)
        if not err:
            chunk = READ_CHUNK
        elif k > 0x1000:
            chunk = 0x1000              # 这块里有洞/读不到，先降到 4 KB
        else:
            addr += k                   # 连 4 KB 都读不到，就当洞跳过


def search(n, windows, size, value, cond=C_EQ, value2=None, align=True,
           progress=None, stop=None, fkind=False):
    needle = pack_val(value, size, fkind) if cond in (C_EQ, C_BTW) else None
    hits = []
    vals = {}
    total = sum(b - a for a, b in windows)
    done = 0
    step = size if align else 1
    for a, b in windows:
        for addr, data in iter_blocks(n, a, b, stop):
            if cond == C_EQ:
                i = data.find(needle)
                while i >= 0:
                    if (addr + i) % step == 0:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    i = data.find(needle, i + 1)
            else:
                lo, hi = (min(value, value2), max(value, value2)) if cond == C_BTW else (value, value)
                for i in range(0, max(0, len(data) - size + 1), step):
                    v = unpack_val(data[i:i + size], size, fkind)
                    if cond == C_BTW and lo <= v <= hi:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    elif cond == C_GT and v > value:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    elif cond == C_GE and v >= value:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    elif cond == C_LT and v < value:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    elif cond == C_LE and v <= value:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
                    elif cond == C_NE and v != value:
                        hits.append(addr + i)
                        vals[addr + i] = data[i:i + size]
            done += len(data)
            if progress:
                progress(done, total, len(hits))
    return hits, vals


# ====================================================================== 指针扫描
def lz_uncompress(src):
    """Edizon / Noexes 的 LZ：每 8 字节一组，组首字节 = 高4位字面量数 | 低4位回退距离。"""
    out = bytearray()
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        i += 1
        front = c >> 4
        back = (c & 0xF) * 8 + 8
        if front:
            out += src[i:i + front]
            i += front
        for _ in range(8 - front):
            j = len(out) - back
            out.append(out[j] if j >= 0 else 0)
    return bytes(out)


def chain_text(base, offs, region="main"):
    """(base, [o1, o2]) → [[main+BASE]+o1]+o2（与 PS-SE / Studio 的写法一致）。"""
    s = "%s+%X" % (region, base)
    for off in offs:
        s = "[" + s + "]"
        if off:
            s += "+%X" % off
    return s


def ptr_last_for(rng):
    """从 main 进堆那一跳的偏移上限：跟着范围走（范围/32）。

    小范围 0x2000 得到 0x100（Breeze 的 last_range 默认值），
    范围放大时自动放宽，不需要用户填。
    """
    return max(0x40, rng // 0x20)


def chain_key(base, offs):
    """把链变成可以前缀比较的整数列表：[base, off1, off2, ...]。"""
    return [base] + list(offs)


def chain_prefix_key(text):
    """把用户写的头部（main+041F8688 / [main+X]+4AD0 / [[main+X]+4AD0]+BD）
    解析成同样的整数列表；写法不对返回 None。括号、空格、0x、前导 0 都不影响。"""
    s = "".join(text.split()).replace("0x", "").replace("0X", "")
    s = s.replace("[", "").replace("]", "").rstrip("+")
    parts = [x for x in s.split("+") if x]
    if len(parts) < 2 or parts[0].lower() != "main":
        return None
    try:
        return [int(x, 16) for x in parts[1:]]
    except ValueError:
        return None


class PtrIndex(object):
    """指针对索引：dump 出来的 (源地址, 目标地址) 对，按目标地址排成 CSR。

    搜索时只要给定“现在这个地址”，就能二分出所有指着它附近（0..range）的槽，
    然后逐层往 main 回溯 —— 就是 Breeze 的 jump back。
    """

    def __init__(self):
        self.main = (0, 0)
        self.heap = (0, 0)
        self.keys = array("Q")       # 去重后的目标地址（升序）
        self.starts = array("Q")     # 每个目标在 srcs 里的起点
        self.srcs = array("Q")       # 指向该目标的槽地址

    def __len__(self):
        return len(self.srcs)

    def build(self, src, dst, main, heap, progress=None, stop=None):
        """src/dst 是等长的 array('Q')；排序后才好二分。"""
        self.main, self.heap = main, heap
        n = len(dst)
        if not n:
            return 0
        order = sorted(range(n), key=dst.__getitem__)
        keys, starts, out = self.keys, self.starts, self.srcs
        prev = None
        for k, i in enumerate(order):
            v = dst[i]
            if v != prev:
                keys.append(v)
                starts.append(len(out))
                prev = v
            out.append(src[i])
            if progress and not (k & 0x3FFFF):
                progress(k, n)
                if stop and stop():
                    return len(out)
        starts.append(len(out))
        return len(out)

    def window(self, lo, hi):
        """目标地址落在 [lo, hi] 的所有 (目标, 源)。"""
        keys, starts, srcs = self.keys, self.starts, self.srcs
        i = bisect.bisect_left(keys, lo)
        j = bisect.bisect_right(keys, hi)
        out = []
        for k in range(i, j):
            v = keys[k]
            for a in range(starts[k], starts[k + 1]):
                out.append((v, srcs[a]))
        return out

    def expand(self, frontier, rng=PTR_RANGE, last=PTR_LAST, num=PTR_NUM,
               maxnode=PTR_MAXNODE, blocked=None):
        """把一层 frontier 展开一层，返回 (下一层节点, 新成链)。

        frontier 的元素是 (当前节点地址, 已确定的正向偏移, 走过的地址)；
        成链表示“某个源落在 main”，这时才把链接住。blocked 里的候选被手动删掉了。
        """
        mlo, mhi = self.main
        nxt, chains = [], []
        seen_next = set()
        for q, offs, hist in frontier:
            got = self.window(q - rng, q)
            if not got:
                continue
            got.reverse()                      # 目标地址越大越近，偏移小的优先
            mains, rest = [], []
            for v, s in got:
                (mains if mlo <= s < mhi else rest).append((v, s))
            # 先处理落在 main 的源：它们能直接成链，不该被堆里成百上千个
            # 更近的候选挤掉（实测：堆里一跳窗口 10 万条，真源排第 1549）
            for v, s in mains:
                off = q - v
                if blocked and (q, off, s) in blocked:
                    continue
                if s == q or s in hist:
                    continue
                if off <= last:                # 从 main 进来那一步单独限死
                    chains.append((s - mlo, (off,) + offs))
            keep = 0
            for v, s in rest:
                off = q - v
                if blocked and (q, off, s) in blocked:
                    continue
                if s == q or s in hist:
                    continue
                st = (s, (off,) + offs)
                if st in seen_next:
                    continue
                seen_next.add(st)
                nxt.append((s, (off,) + offs, hist + (s,)))
                keep += 1
                if keep >= num or keep >= maxnode:
                    break
        return nxt, chains

    def candidates(self, q, rng=PTR_RANGE, last=PTR_LAST, num=PTR_NUM,
                   cap=800):
        """给分析窗用：列出某个节点的候选（按展开时的顺序），标记哪些会被保留。"""
        mlo, mhi = self.main
        got = self.window(q - rng, q)
        got.reverse()
        out, keep = [], 0
        for v, s in got:
            off = q - v
            is_main = mlo <= s < mhi
            kept = is_main and off <= last
            if not is_main:
                keep += 1
                kept = keep <= num
            out.append((q, off, s, is_main, kept))
            if len(out) >= cap:
                break
        return out

    def chains(self, target, depth=PTR_DEPTH, rng=PTR_RANGE, last=PTR_LAST,
               num=PTR_NUM, maxnode=PTR_MAXNODE, budget=PTR_BUDGET,
               limit=PTR_CHAINS, stop=None, progress=None):
        """从 target 反向跳回 main；返回 [(main 内偏移, (o1, o2, ...)), ...]。

        按层推进（BFS），所以先出现的链一定更短；num 是每个节点只保留最近的
        几条候选源（对齐 Breeze 的 num_offsets），hist 用来防环。
        """
        res = []
        seen_res = set()
        t0 = time.time()
        frontier = [(target, (), (target,))]
        for lvl in range(max(1, depth)):
            if stop and stop():
                return res
            if time.time() - t0 > budget:
                return res
            nxt, found = self.expand(frontier, rng, last, num, maxnode)
            for base, offs in found:
                key = (base, offs)
                if key in seen_res:            # dump 里有重复对，别出重复链
                    continue
                seen_res.add(key)
                res.append(key)
                if len(res) >= limit:
                    return res
            if progress:
                progress(lvl + 1, len(nxt), len(res))
            frontier = nxt
            if not frontier:
                break
        return res


def parse_chain_full(text):
    """[[main+041F8688]+4AD0]+867C8 / heap+2AE30000 → (region, base, (offs...))。

    main / heap 前缀都认；没有 [ ] 的写法就是“地址本身”，offs 为空。
    前导 0x、空格、大小写都不影响。
    """
    s = "".join(text.split()).replace("0x", "").replace("0X", "").lower()
    if not s:
        raise ValueError("空表达式")
    i = 0
    region = ["main"]

    def expr():
        nonlocal i
        if i < len(s) and s[i] == "[":
            i += 1
            base, offs = expr()
            if i >= len(s) or s[i] != "]":
                raise ValueError("缺少 ]：" + text)
            i += 1
            off = 0
            if i < len(s) and s[i] == "+":
                i += 1
                st = i
                while i < len(s) and s[i] not in "[]+":
                    i += 1
                off = int(s[st:i], 16)
            return base, offs + [off]
        for name in ("main", "heap"):
            if s.startswith(name, i):
                region[0] = name
                i += len(name)
                break
        else:
            raise ValueError("不是 main+ 或 heap+ 开头的链：" + text)
        if i < len(s) and s[i] == "+":
            i += 1
        st = i
        while i < len(s) and s[i] not in "[]+":
            i += 1
        tok = s[st:i]
        if not tok:
            raise ValueError("缺少数值：" + text)
        return int(tok, 16), []

    base, offs = expr()
    if i != len(s):
        raise ValueError("多余的字符：" + s[i:])
    return region[0], base, tuple(offs)


def parse_chain_text(text):
    """把 [[main+1D40E8]+4AD0]+867C8 解回 (base, (offs...))（只收 main 链）。"""
    region, base, offs = parse_chain_full(text)
    if region != "main":
        raise ValueError("这是 heap 链，指针表里只放 main 链：" + text)
    return base, offs


CHEAT_SIZES = {1: "1 字节", 2: "2 字节", 4: "4 字节", 8: "8 字节"}


def cheat_lines(region, base, offs, size, value, reg=0xF):
    """指针链 → Atmosphere / Breeze 金手指行（一行一条代码）。

    以 main+BASE 为例（reg=0xF）：
        580F0000 BASE            R15 = *(u64*)(main + BASE)
        580F1000 跳1             R15 = *(u64*)(R15 + 跳1)      每多一层多一行
        780F0000 末偏移          R15 += 末偏移
        640F0000 00000000 值     *(u32*)(R15) = 值
    heap 链只是把第一行的 M 位换成 1（581F0000）。没有 [ ] 的纯地址直接用 0 型直写。
    reg 就是“register to be used”，链式金手指用哪一号寄存器（默认 R15）。
    """
    if size not in (1, 2, 4, 8):
        raise ValueError("宽度只能是 1 / 2 / 4 / 8 字节")
    if not 0 <= reg <= 0xF:
        raise ValueError("寄存器只能是 R0～R15")
    m = 1 if region == "heap" else 0
    r = reg << 16
    value &= (1 << (8 * size)) - 1
    a = base & 0xFFFFFFFFFF
    if not offs:                                # 不读指针，直接写这个地址
        head = (size << 24) | (m << 20) | r | ((a >> 32) & 0xFF)
        if size == 8:
            return ["%08X %08X %08X %08X" % (head, a & 0xFFFFFFFF,
                                              (value >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF)]
        return ["%08X %08X %08X" % (head, a & 0xFFFFFFFF, value & 0xFFFFFFFF)]
    out = ["%08X %08X" % (0x58000000 | (m << 20) | r | ((a >> 32) & 0xFF), a & 0xFFFFFFFF)]
    for off in offs[:-1]:
        if off < 0 or off > 0xFFFFFFFFFF:
            raise ValueError("中间那一跳的偏移超出 40 位")
        out.append("%08X %08X" % (0x58001000 | r | ((off >> 32) & 0xFF), off & 0xFFFFFFFF))
    last = offs[-1]
    if last:
        if last < 0 or last > 0xFFFFFFFF:
            raise ValueError("最后一跳的偏移超出 32 位")
        out.append("%08X %08X" % (0x78000000 | r, last & 0xFFFFFFFF))
    head = 0x60000000 | (size << 24) | r
    if size == 8:
        out.append("%08X %08X %08X" % (head, (value >> 32) & 0xFFFFFFFF, value & 0xFFFFFFFF))
    else:
        out.append("%08X %08X %08X" % (head, 0, value & 0xFFFFFFFF))
    return out


def cheat_writes(lines, read, main=0, heap=0):
    """把一段金手指代码走一遍，返回 [(地址, 宽度, 值)]，供 Noexes 直接写入。

    只支持能自己算出地址和值的类型：0/4/5/6/7/9。条件、循环、按键、
    保存/恢复寄存器、静态寄存器、代码补丁一律报错——宁可不写，也不瞎写。
    """
    words = []
    for raw in lines:
        for p in raw.split():
            words.append(int(p, 16))
    regs = [0] * 16
    out = []
    i = 0

    def base(m):
        if m == 0:
            return main
        if m == 1:
            return heap
        raise ValueError("这条金手指用的是 main/heap 以外的内存区域（M=%d）" % m)

    def arith(op, a, b, width):
        mask = (1 << (8 * (width or 8))) - 1
        v = {0: a + b, 1: a - b, 2: a * b, 3: a << (b & 63), 4: a >> (b & 63),
             5: a & b, 6: a | b, 7: ~a, 8: a ^ b, 9: a}.get(op)
        if v is None:
            raise ValueError("不认识的运算 %d" % op)
        return v & mask

    while i < len(words):
        w = words[i]
        t = w >> 28
        width = (w >> 24) & 0xF
        m = (w >> 20) & 0xF
        r = (w >> 16) & 0xF
        a40 = ((w & 0xFF) << 32) | (words[i + 1] if i + 1 < len(words) else 0)
        if t == 0x0:
            val = (words[i + 2] << 32 | words[i + 3]) if width == 8 else words[i + 2]
            out.append((base(m) + regs[r] + a40, width, val & ((1 << (8 * width)) - 1)))
            i += 4 if width == 8 else 3
        elif t == 0x4:
            regs[r] = words[i + 1] << 32 | words[i + 2]
            i += 3
        elif t == 0x5:
            mode = (w >> 12) & 0xF
            at = (regs[r] if mode == 1 else base(m)) + a40
            data, err = read(at, width)
            if err or len(data or b"") < width:
                raise ValueError("指针链在 0x%X 读不通" % at)
            regs[r] = int.from_bytes(data[:width], "little")
            i += 2
        elif t == 0x6:
            use, o = (w >> 8) & 0xF, (w >> 4) & 0xF
            at = regs[r] + (regs[o] if use else 0)
            val = words[i + 1] << 32 | words[i + 2]
            out.append((at, width, val & ((1 << (8 * width)) - 1)))
            i += 3
        elif t == 0x7:
            regs[r] = arith((w >> 12) & 0xF, regs[r], words[i + 1], width)
            i += 2
        elif t == 0x9:
            op, s, imm, s2 = (w >> 20) & 0xF, (w >> 12) & 0xF, (w >> 8) & 0xF, (w >> 4) & 0xF
            if imm:
                regs[r] = arith(op, regs[s], words[i + 1], width)
                i += 2
            else:
                regs[r] = arith(op, regs[s], regs[s2], width)
                i += 1
        else:
            raise ValueError("类型 %X 的金手指 Noexes 自己算不了（条件/循环/按键/ASM）" % t)
    if not out:
        raise ValueError("这条金手指没有可写入的内容")
    return out


def _cheat_apply(n, lines, main, heap):
    """按当前内存算出每条写入，先存原值再写；中途失败会把已写的回滚。"""
    writes = cheat_writes(lines, n.read, main, heap)
    saved = []
    for addr, size, _v in writes:
        old, err = n.read(addr, size)
        if err or len(old or b"") < size:
            raise ValueError("写之前读不到 0x%X，已停下" % addr)
        saved.append((addr, bytes(old[:size])))
    done = 0
    try:
        for addr, size, value in writes:
            n.write(addr, pack(value, size))
            done += 1
    except Exception:
        for addr, raw in reversed(saved[:done]):
            try:
                n.write(addr, raw)
            except Exception:            # noqa: BLE001
                pass
        raise
    return saved


def _cheat_restore(n, saved):
    """把记下的原值写回去（倒序，链式写入时更安全）。"""
    for addr, raw in reversed(saved or []):
        n.write(addr, raw)


def cheat_block(name, lines):
    """一条金手指的文本块（Atmosphere 的 [名称] + 代码行）。"""
    name = " ".join(str(name).split()).replace("[", "(").replace("]", ")")
    return "[%s]\n%s\n" % (name or "cheat", "\n".join(lines))


def parse_cheat_file(text):
    """[名称] 开头的金手指文本 → [{"name", "lines"}]；Breeze 的 {名称} 也认。"""
    out, cur = [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if len(line) >= 2 and line[0] in "[{" and line[-1] in "]}":
            cur = {"name": line[1:-1].strip() or "cheat", "lines": []}
            out.append(cur)
            continue
        if cur is None:
            continue
        parts = line.split()
        if all(len(p) == 8 and all(c in "0123456789abcdefABCDEF" for c in p) for p in parts):
            cur["lines"].append(" ".join(p.upper() for p in parts))
    return [c for c in out if c["lines"]]


def read_scan_file(path):
    """读 ptr/<tid>.txt：每块以 '# scan 时间 target=..' 开头，后面一行一条链。"""
    scans = []
    cur = None
    try:
        with open(path, encoding="utf-8") as fp:
            for line in fp:
                line = line.strip()
                if line.startswith("# scan"):
                    cur = {"stamp": "", "target": 0, "depth": 0, "range": 0,
                           "last": 0, "num": 0, "main": 0, "chains": []}
                    parts = line[6:].strip().split()
                    if len(parts) >= 2:
                        cur["stamp"] = parts[0] + " " + parts[1]
                    for kv in parts[2:]:
                        k, _, v = kv.partition("=")
                        if not v:
                            continue
                        try:
                            cur[k] = int(v, 16 if k in ("target", "range", "last", "main") else 10)
                        except ValueError:
                            pass
                    scans.append(cur)
                elif line and cur is not None:
                    try:
                        base, offs = parse_chain_text(line)
                    except ValueError:
                        continue
                    cur["chains"].append((base, offs))
    except OSError:
        return []
    return scans


def write_scan_file(path, scans):
    """把历史扫描写回 ptr/<tid>.txt（和 ptr_save_scan 的格式一致）。"""
    with open(path, "w", encoding="utf-8") as fp:
        for s in scans:
            fp.write("# scan %s target=%X depth=%d range=%X last=%X num=%d main=%X count=%d\n"
                     % (s.get("stamp") or "", s.get("target", 0), s.get("depth", 0),
                        s.get("range", 0), s.get("last", 0), s.get("num", 0),
                        s.get("main", 0), len(s.get("chains") or [])))
            for base, offs in (s.get("chains") or []):
                fp.write(chain_text(base, offs) + "\n")
            fp.write("\n")


# ====================================================================== 界面
def root_rect(root):
    """主窗口客户区 (x, y, w, h)；还没映射时退回整块屏幕。"""
    w, h = root.winfo_width(), root.winfo_height()
    if w <= 1 or h <= 1:
        return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()
    return root.winfo_rootx(), root.winfo_rooty(), w, h


def place_on_root(win, root, w=None, h=None):
    """把弹窗摆到主窗口客户区正中。

    全部弹窗都走这里，不再各算各的：用实际窗口位置和实际尺寸算，
    主窗口拖到哪就在哪居中，多屏 / 缩放也不会跑偏。
    """
    win.update_idletasks()
    if w is None:
        w = win.winfo_reqwidth()
    if h is None:
        h = win.winfo_reqheight()
    rx, ry, rw, rh = root_rect(root)
    x = rx + max(0, (rw - w) // 2)
    y = ry + max(0, (rh - h) // 2)
    win.geometry("+%d+%d" % (x, y))
    if win.winfo_ismapped():
        # wm geometry 摆的是外框，winfo_rootx/y 算的是客户区：
        # 把标题栏 + 边框的差补回来；只在差是“边框尺度”时才认，免得几何还没生效就去补。
        dx = win.winfo_rootx() - x
        dy = win.winfo_rooty() - y
        if 0 <= dx <= 40 and 0 <= dy <= 80 and (dx or dy):
            win.geometry("+%d+%d" % (x - dx, y - dy))
    return x, y


class _MsgBox(object):
    """自绘提示窗（居中于主窗口），代替系统 messagebox，行为保持兼容。"""

    def __init__(self, root, mod):
        self._root = root
        self._mod = mod

    def __getattr__(self, name):
        fn = getattr(self._mod, name)

        def call(*a, **kw):
            kw.setdefault("parent", self._root)
            return fn(*a, **kw)

        return call

    def _dialog(self, title, message, buttons):
        root = self._root
        win = tk.Toplevel(root)
        win.title(title or "")
        win.transient(root)
        win.resizable(False, False)
        body = ttk.Frame(win, padding=(20, 16, 20, 12))
        body.pack(fill="both", expand=True)
        tk.Label(body, text=str(message or ""), font=("Microsoft YaHei UI", 9),
                 justify="left", anchor="w", wraplength=460).pack(anchor="w")
        bar = ttk.Frame(body)
        bar.pack(fill="x", pady=(16, 0))
        result = {"v": None}

        def done(v):
            result["v"] = v
            win.destroy()

        for text, val in reversed(list(buttons)):
            ttk.Button(bar, text=text, width=8,
                       command=lambda v=val: done(v)).pack(side="right", padx=(8, 0))
        win.bind("<Escape>", lambda e: done(None))
        win.bind("<Return>", lambda e: done(buttons[0][1]))
        win.update_idletasks()
        w, h = win.winfo_reqwidth(), win.winfo_reqheight()
        place_on_root(win, root, w, h)
        try:
            win.wait_visibility()
            place_on_root(win, root, w, h)     # 映射后再对一次，补上标题栏和边框
            win.grab_set()
        except tk.TclError:
            pass
        win.focus_force()
        root.wait_window(win)
        return result["v"]

    def showinfo(self, title=None, message=None, **kw):
        self._dialog(title, message, [("确定", True)])
        return "ok"

    def showerror(self, title=None, message=None, **kw):
        self._dialog(title, message, [("确定", True)])
        return "ok"

    def askyesno(self, title=None, message=None, **kw):
        return bool(self._dialog(title, message, [("是", True), ("否", False)]))


class CheatDialog(object):
    """「制作金手指」弹窗：名称 / 地址 / 字节 / 数值(HEX) / 寄存器。

    show() 返回 {"name", "lines"}，取消返回 None。
    """

    SIZES = ("1 字节", "2 字节", "4 字节", "8 字节")

    def __init__(self, app, name="", expr="", size=4, value="", hexmode=True, reg=None,
                 on_done=None):
        self.app = app
        self.root = app.root
        self.result = None
        self.on_done = on_done
        if reg is None:                       # 链式金手指习惯用 R15，直写用 R0
            reg = 15 if "[" in expr else 0
        self._build(name, expr, size, value, hexmode, reg)

    # ---- 界面
    def _build(self, name, expr, size, value, hexmode, reg):
        win = self.win = tk.Toplevel(self.root)
        win.title("制作金手指")
        win.transient(self.root)
        win.resizable(False, False)
        f = ttk.Frame(win, padding=(16, 14, 16, 12))
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="名称").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.e_name = ttk.Entry(f, width=42)
        self.e_name.grid(row=0, column=1, columnspan=4, sticky="we", pady=(0, 6))

        ttk.Label(f, text="地址").grid(row=1, column=0, sticky="w", pady=(0, 6))
        self.e_expr = ttk.Entry(f, width=42)
        self.e_expr.grid(row=1, column=1, columnspan=4, sticky="we", pady=(0, 6))

        ttk.Label(f, text="字节").grid(row=2, column=0, sticky="w")
        self.c_size = ttk.Combobox(f, values=list(self.SIZES), width=7, state="readonly")
        self.c_size.grid(row=2, column=1, sticky="w", padx=(4, 14))
        ttk.Label(f, text="数值").grid(row=2, column=2, sticky="w")
        self.e_val = ttk.Entry(f, width=20)
        self.e_val.grid(row=2, column=3, sticky="we", padx=(4, 8))
        self.v_hex = tk.BooleanVar(value=hexmode)
        ttk.Checkbutton(f, text="HEX", variable=self.v_hex,
                        command=self._toggle_hex).grid(row=2, column=4, sticky="w")

        ttk.Label(f, text="寄存器").grid(row=3, column=0, sticky="w", pady=(6, 6))
        self.c_reg = ttk.Combobox(f, values=["R%d" % i for i in range(16)],
                                  width=6, state="readonly")
        self.c_reg.grid(row=3, column=1, sticky="w", padx=(4, 10), pady=(6, 6))

        self.prev = tk.Text(f, height=5, width=44, font=("Consolas", 9), wrap="none",
                            borderwidth=1, relief="solid", background="#fbfbfc")
        self.prev.grid(row=4, column=0, columnspan=5, sticky="we", pady=(2, 2))
        self.msg = ttk.Label(f, text="", foreground="#c62828")
        self.msg.grid(row=5, column=0, columnspan=5, sticky="w")

        bar = ttk.Frame(f)
        bar.grid(row=6, column=0, columnspan=5, sticky="e", pady=(8, 0))
        ttk.Button(bar, text="取消", width=8, command=self._cancel).pack(side="right")
        ttk.Button(bar, text="添加", width=8, command=self._ok).pack(side="right", padx=(0, 8))

        self.e_name.insert(0, name)
        self.e_expr.insert(0, expr)
        self.c_size.set(CHEAT_SIZES.get(size, "4 字节"))
        self.c_reg.set("R%d" % reg)
        self.e_val.insert(0, value)

        for w in (self.e_name, self.e_expr, self.e_val):
            w.bind("<KeyRelease>", lambda e: self._preview())
        for w in (self.c_size, self.c_reg):
            w.bind("<<ComboboxSelected>>", lambda e: self._preview())
        win.bind("<Escape>", lambda e: self._cancel())
        win.protocol("WM_DELETE_WINDOW", self._cancel)
        self.e_expr.focus_set()
        self._preview()

    def _set_prev(self, text):
        self.prev.config(state="normal")
        self.prev.delete("1.0", "end")
        self.prev.insert("1.0", text)
        self.prev.config(state="disabled")

    # ---- 取值 / 生成
    def _value(self, size):
        s = self.e_val.get().strip().replace("_", "")
        if not s:
            raise ValueError("填一个数值")
        nbytes = 8 * size
        if self.v_hex.get():
            try:
                v = int(s[2:] if s.lower().startswith("0x") else s, 16)
            except ValueError:
                raise ValueError("不是十六进制：%s" % s)
        else:
            try:
                v = int(s, 10)
            except ValueError:
                raise ValueError("不是十进制：%s" % s)
        mask = (1 << nbytes) - 1
        if v < 0:
            if v < -(1 << (nbytes - 1)):
                raise ValueError("超出 %d 字节" % size)
            v &= mask
        if v > mask:
            raise ValueError("超出 %d 字节" % size)
        return v

    def _toggle_hex(self):
        s = self.e_val.get().strip()
        try:
            if s:
                if self.v_hex.get():
                    v = int(s, 10) & ((1 << 64) - 1)
                    self.e_val.delete(0, "end")
                    self.e_val.insert(0, "%X" % v)
                else:
                    v = int(s[2:] if s.lower().startswith("0x") else s, 16)
                    self.e_val.delete(0, "end")
                    self.e_val.insert(0, str(v))
        except ValueError:
            pass
        self._preview()

    def _make(self):
        expr = self.e_expr.get().strip()
        if not expr:
            raise ValueError("填地址：main+… / heap+… / [main+…]+…")
        try:
            region, base, offs = parse_chain_full(expr)
        except ValueError:
            try:                              # 也接受纯十六进制绝对地址
                a = int(expr.replace("0x", "").replace("0X", ""), 16)
            except ValueError:
                raise ValueError("地址写法看不懂")
            fixed = self.app.addr_expr(a)
            if not fixed:
                if not self.app.n:
                    raise ValueError("没连接时只能用 main+ / heap+ 写法")
                raise ValueError("这个地址不在 main / heap 里，金手指写不了")
            region, base, offs = parse_chain_full(fixed)
        size = TYPES.get(self.c_size.get(), 4)
        value = self._value(size)
        reg = int(self.c_reg.get().lstrip("R"))
        name = " ".join(self.e_name.get().split()) or "金手指 %d" % (len(self.app.cheats) + 1)
        return {"name": name, "lines": cheat_lines(region, base, offs, size, value, reg)}

    def _preview(self):
        try:
            got = self._make()
        except ValueError as e:
            text = str(e)
            self.msg.config(text="" if text.startswith("填") else "× " + text)
            self._set_prev("")
            return
        self.msg.config(text="")
        self._set_prev("\n".join(got["lines"]))

    def _ok(self):
        try:
            got = self._make()
        except ValueError as e:
            self.msg.config(text="× " + str(e))
            return
        self.result = got
        self._close()
        if self.on_done:
            self.on_done(got)

    def _cancel(self):
        self.result = None
        self._close()
        if self.on_done:
            self.on_done(None)

    def _close(self):
        try:
            self.win.destroy()
        except tk.TclError:
            pass

    # ---- 显示
    def show(self):
        """非模态：弹窗开着也能继续在主页上选、改。"""
        self.win.update_idletasks()
        w, h = self.win.winfo_reqwidth(), self.win.winfo_reqheight()
        place_on_root(self.win, self.root, w, h)
        self.win.after(20, lambda: place_on_root(self.win, self.root, w, h))
        self.win.focus_force()
        return self

    def fill(self, name="", expr="", size=4, value=""):
        """弹窗已经开着时，换成新一份预填。"""
        self.e_name.delete(0, "end")
        self.e_name.insert(0, name)
        self.e_expr.delete(0, "end")
        self.e_expr.insert(0, expr)
        self.c_size.set(CHEAT_SIZES.get(size, "4 字节"))
        self.c_reg.set("R%d" % (15 if "[" in expr else 0))
        self.e_val.delete(0, "end")
        self.e_val.insert(0, value)
        self.msg.config(text="")
        self._preview()


class TabHost(object):
    """极简页签宿主：代替 ttk.Notebook，配合自绘页签条（ttk 主题不允许自定义页签颜色）。"""

    def __init__(self, container):
        self.container = container
        self.pages = []
        self.texts = {}
        self.cur = None
        self.cb = None

    def add(self, page, text=""):
        self.pages.append(page)
        self.texts[str(page)] = text
        if self.cur is None:
            self.select(page)

    def bind(self, seq, fn):
        if seq == "<<NotebookTabChanged>>":
            self.cb = fn

    def select(self, page=None):
        if page is None:
            return str(self.cur) if self.cur is not None else ""
        if page not in self.pages:
            return ""
        if self.cur is not page:
            if self.cur is not None:
                self.cur.pack_forget()
            page.pack(fill="both", expand=True)
            self.cur = page
            if self.cb:
                self.cb(None)
        return str(page)

    def tab(self, page, opt="text"):
        return self.texts.get(str(page), "") if opt == "text" else ""


class App(object):
    def __init__(self, root):
        self.root = root
        global messagebox
        if not isinstance(messagebox, _MsgBox):
            messagebox = _MsgBox(root, messagebox)
        st = ttk.Style(root)
        st.configure("TCombobox", padding=(3, 2))   # 23px，和默认字体的输入框一致
        # 进度条：vista 主题是原生绘制，不认 background；从 clam 借一个条形元素自绘成页签色
        try:
            st.element_create("Pink.pbar", "from", "clam")
        except tk.TclError:
            pass
        st.layout("Pink.Horizontal.TProgressbar", [
            ("Horizontal.Progressbar.trough", {"sticky": "nswe", "children": [
                ("Pink.pbar", {"side": "left", "sticky": "nswe"})]})])
        st.configure("Pink.Horizontal.TProgressbar", background=TAB_PINK,
                     troughcolor="#f5f6f8", bordercolor="#d9dde2",
                     lightcolor=TAB_PINK, darkcolor=TAB_PINK)
        st.configure("Grid.Treeview", rowheight=22, background="#ffffff",
                     fieldbackground="#ffffff", borderwidth=1, relief="solid")
        st.configure("Treeview", rowheight=22, background="#ffffff",
                     fieldbackground="#ffffff")
        for name in ("Treeview", "Grid.Treeview"):
            st.map(name, background=[("selected", TAB_PINK)],
                   foreground=[("selected", "#ffffff")])
        self.n = None
        self.regions = []
        self.bid = ""              # 当前游戏的 build id（连上后扫 main 的 build-id note）
        self._bid_busy = False
        self.hits = []
        self.hist = []
        self._vals = {}
        self._prev_vals = {}
        self.page_no = 0
        self._scanning = False
        self.cur = 0
        self.sel = None
        self.stop = False
        self.refreshing = False
        self._last_auto = 0.0
        self._last_auto_res = 0.0
        self._res_started = 0.0
        self.watch = []
        self._watch_busy = False
        self._watch_pending = False
        self._last_auto_watch = 0.0
        self._page = None
        self.scope_map = {}
        self._region_rows = []
        self._picked = None
        self._ptr_result = None
        self._ctx_region = None
        self._suppress = False
        self.res_hex = None
        self._locked = False
        self.ptr_ix = None           # PtrIndex
        self.ptr_chains = []         # [(main 偏移, (o1, ...)), ...]
        self.ptr_land = {}           # 链下标 → (落地地址, 绑定值)
        self.ptr_stop = False
        self.ptr_busy = False
        self.ptr_frontier = []       # 逐层模式的当前层：[(节点, 偏移, 历史)]
        self.ptr_level = -1          # -1 = 没开始逐层
        self.ptr_blocked = set()     # 手动删掉的候选 (节点, 偏移, 源)
        self.ptr_seen = set()        # 已出过的链，去重用
        self.ptr_main = 0            # 当前这批链引用的 main 基址
        self.ptr_keep = set()        # 过滤后保留、要高亮的行
        self.cheats = []             # Cheats 页：([{"name": str, "lines": [str, ...]}, ...])
        self.cheat_sel = None
        self._cheat_dlg = None       # 制作金手指弹窗（非模态，同时只开一个）
        self._mv_apply = None        # 弹窗打开时，主页面改字节同步给它
        self._buf_start = 0          # 内存页当前缓冲的起始地址（0x2000 一段）
        self.q = queue.Queue()
        root.title("%s v%s - by露易娘" % (APP_NAME, APP_VER))
        _icon = resource_path(os.path.join("img", "app.ico"))   # 窗口 / 任务栏 / 弹窗都用 img\app.ico
        if os.path.exists(_icon):
            try:
                root.iconbitmap(_icon)                  # 当前主窗口
                root.iconbitmap(default=_icon)          # 之后弹出的 Toplevel
            except tk.TclError:
                pass
        self.conf = load_conf()
        geo = self.conf.get("geometry")
        if not geo:                        # 第一次运行：没有配置就摆在屏幕中间
            sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
            w, h = 1040, 650
            geo = "%dx%d+%d+%d" % (w, h, max(0, (sw - w) // 2),
                                   max(0, (sh - h) // 2))
        try:
            root.geometry(geo)
        except tk.TclError:
            root.geometry("1040x650")
        root.minsize(1040, 600)
        root.protocol("WM_DELETE_WINDOW", self.on_close)      # 低于这个宽度，左栏和内存区之间就没空隙了
        self._build()
        root.after(60, self.pump)
        root.after(120, self.auto_tick)
        root.after(250, self.flash_tick)

    def _build(self):
        bar = ttk.Frame(self.root, padding=(8, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="Switch IP").pack(side="left")
        self.ip = ttk.Entry(bar, width=16)
        self.ip.insert(0, self.conf.get("ip") or DEFAULT_IP)
        self.ip.pack(side="left", padx=4)
        self.b_conn = ttk.Button(bar, text="连接", command=self.connect)
        self.b_conn.pack(side="left", padx=4)
        self.b_disc = ttk.Button(bar, text="断开", command=self.disconnect, state="disabled")
        self.b_disc.pack(side="left")
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="暂停", width=6, command=self.do_pause).pack(side="left")
        ttk.Button(bar, text="继续", width=6, command=self.do_resume).pack(side="left", padx=4)
        self.info = ttk.Label(bar, text="未连接")
        self.info.pack(side="left", padx=12)

        # ---- 常驻指针计算器（切页也在）
        bar2 = ttk.Frame(self.root, padding=(8, 0, 8, 6))
        bar2.pack(fill="x")
        ttk.Label(bar2, text="指针").pack(side="left")
        self.hdr_ptr = ttk.Entry(bar2, width=42)
        self.hdr_ptr.pack(side="left", padx=4)
        self.hdr_ptr.bind("<Return>", lambda e: self.calc_ptr())
        ttk.Button(bar2, text="计算", width=6, command=self.calc_ptr).pack(side="left")
        ttk.Label(bar2, text="结果").pack(side="left", padx=(10, 2))
        self.hdr_res = ttk.Entry(bar2, width=18, state="readonly")
        self.hdr_res.pack(side="left")
        ttk.Button(bar2, text="跳转", width=6, command=self.jump_ptr).pack(side="left", padx=(4, 0))
        ttk.Button(bar2, text="复制", width=6, command=self.copy_ptr).pack(side="left", padx=4)
        b_to = ttk.Button(bar2, text="寻找指针", width=8, command=self.ptr_from_header)
        b_to.pack(side="left")
        Tip(b_to, "把上面的计算结果填到「寻找指针」的地址里")

        ttk.Button(bar2, text="进制换算", width=8,
                   command=self.unit_tool).pack(side="left", padx=(10, 0))

        self._tab_bg = ttk.Style(self.root).lookup("TFrame", "background") or "#f0f0f0"
        self.tabbar = tk.Frame(self.root, bg=self._tab_bg)
        self.tabbar.pack(fill="x", padx=8, pady=(2, 0))
        self.pages = ttk.Frame(self.root)
        self.pages.pack(fill="both", expand=True, padx=8, pady=(0, 4))
        self.nb = TabHost(self.pages)
        self.t_search = ttk.Frame(self.pages, padding=8)
        self.t_mem = ttk.Frame(self.pages, padding=8)
        self.t_watch = ttk.Frame(self.pages, padding=8)
        self.t_ptr = ttk.Frame(self.pages, padding=8)
        self.t_cheat = ttk.Frame(self.pages, padding=8)
        self.t_about = ttk.Frame(self.pages, padding=8)
        self._build_search()
        self._build_mem()
        self._build_watch()
        self._build_ptr()
        self._build_cheats()
        self._build_about()
        self._build_tabs()

        self.status = ttk.Label(self.root, text="就绪", anchor="w", padding=(10, 2))
        self.status.pack(fill="x")
        self.prog_wrap = ttk.Frame(self.root, height=16)
        self.prog_wrap.pack(fill="x", padx=8, pady=(0, 6))
        self.prog_wrap.pack_propagate(False)
        self.prog = ttk.Progressbar(self.prog_wrap, mode="determinate",
                                    style="Pink.Horizontal.TProgressbar")
        self.prog.pack(fill="both", expand=True)

    def _build_search(self):
        f = self.t_search

        # ---- 左：内存映射表（固定 330，不随窗口拉伸）
        left = ttk.Frame(f, width=320)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        lhead = ttk.Frame(left)
        lhead.pack(fill="x")
        ttk.Label(lhead, text="内存映射").pack(side="left")
        lwrap = ttk.Frame(left)
        lwrap.pack(fill="both", expand=True, pady=(4, 0))
        self.meminfo = ttk.Treeview(lwrap, columns=("type", "start", "end", "perm"),
                                    show="headings", selectmode="browse")
        for c, txt, w in (("type", "类型", 65), ("start", "起址", 95),
                          ("end", "止址", 95), ("perm", "权限", 36)):
            self.meminfo.heading(c, text=txt)
            # 前三列宽固定，多出来的宽度全部给「权限」，右侧不再留空
            self.meminfo.column(c, width=w, anchor="center", stretch=(c == "perm"))
        msb = ttk.Scrollbar(lwrap, orient="vertical", command=self.meminfo.yview)
        self.meminfo.configure(yscrollcommand=msb.set)
        self.meminfo.pack(side="left", fill="both", expand=True)
        msb.pack(side="right", fill="y")
        self.meminfo.bind("<<TreeviewSelect>>", self.pick_region)
        self.region_menu = tk.Menu(self.root, tearoff=0)
        self.region_menu.add_command(label="跳转到内存", command=self.region_to_mem)
        self.region_menu.add_separator()
        self.region_menu.add_command(label="设为搜索范围", command=self.region_set_range)
        self.region_menu.add_command(label="设为起点", command=self.region_set_lo)
        self.region_menu.add_command(label="设为终点", command=self.region_set_hi)
        self.meminfo.bind("<Button-3>", self.popup_region)

        # ---- 右：搜索
        right = ttk.Frame(f)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))
        row = ttk.Frame(right)
        row.pack(fill="x")
        ttk.Label(row, text="范围").pack(side="left")
        self.scope = ttk.Combobox(row, values=SCOPES, width=22, state="readonly")
        self.scope.set(SC_ALL)
        self.scope.pack(side="left", padx=4)
        ttk.Label(row, text="起").pack(side="left")
        self.lo = ttk.Entry(row, width=13)
        self.lo.pack(side="left", padx=2)
        ttk.Label(row, text="止").pack(side="left")
        self.hi = ttk.Entry(row, width=13)
        self.hi.pack(side="left", padx=2)
        self.lo.bind("<KeyRelease>", self._typed)
        self.hi.bind("<KeyRelease>", self._typed)
        self.range_lbl = None
        self.scope.bind("<<ComboboxSelected>>", lambda e: self.on_scope())

        row2 = ttk.Frame(right)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Label(row2, text="类型").pack(side="left")
        self.vtype = ttk.Combobox(row2, values=list(TYPES), width=8, state="readonly")
        self.vtype.set("4 字节")
        self.vtype.pack(side="left", padx=4)
        ttk.Label(row2, text="条件").pack(side="left")
        self.cond = ttk.Combobox(row2, values=CONDS, width=8, state="readonly")
        self.cond.set(C_EQ)
        self.cond.pack(side="left", padx=4)
        self.cond.bind("<<ComboboxSelected>>", lambda e: self.sync_cond())
        ttk.Label(row2, text="值").pack(side="left")
        self.is_hex = tk.BooleanVar(value=True)
        self.sval = tk.StringVar()
        self._spad = self._hexvar(self.sval, self._search_len, lambda: self.is_hex.get(),
                                  floatfn=lambda: self._is_float())
        self.value = ttk.Entry(row2, width=14, textvariable=self.sval)
        self.value.pack(side="left", padx=4)
        self.value.bind("<FocusOut>", self._spad)
        self.value.bind("<Return>", self._spad)
        self.sval.set("0" * (TYPES[self.vtype.get()] * 2))      # 默认就带值
        self.hex_chk = ttk.Checkbutton(row2, text="HEX", variable=self.is_hex,
                                       command=self._on_hex_toggle)
        self.hex_chk.pack(side="left")
        ttk.Label(row2, text="至").pack(side="left", padx=(6, 0))
        self.sval2 = tk.StringVar()
        self._spad2 = self._hexvar(self.sval2, self._search_len, lambda: self.is_hex.get(),
                                   pad_empty=False)
        self.value2 = ttk.Entry(row2, width=10, textvariable=self.sval2,
                                state="disabled")
        self.value2.pack(side="left", padx=2)
        self.value2.bind("<FocusOut>", self._spad2)
        self.vtype.bind("<<ComboboxSelected>>", lambda e: self._on_type_change())
        self.align = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="对齐", variable=self.align).pack(side="left", padx=(6, 0))
        self.sync_cond()

        row3 = ttk.Frame(right)
        row3.pack(fill="x", pady=(8, 0))
        self.b_first = ttk.Button(row3, text="首次搜索", command=self.do_search)
        self.b_first.pack(side="left")
        Tip(self.b_first, "重新扫一遍全部范围找这个值（运行中要先按取消）")
        self.b_cancel = ttk.Button(row3, text="取消", command=self.do_cancel,
                                   state="disabled")
        self.b_cancel.pack(side="left", padx=4)
        Tip(self.b_cancel, "中断当前这一轮搜索/筛选，已有结果保留")
        self.b_next = ttk.Button(row3, text="再次搜索", command=self.do_next)
        self.b_next.pack(side="left")
        Tip(self.b_next, "用新填的值，在当前候选里再筛一次")
        self.b_reset = ttk.Button(row3, text="重置", command=self.clear)
        self.b_reset.pack(side="left", padx=4)
        Tip(self.b_reset, "清空所有候选和值，从头开始")
        self.b_undo = ttk.Button(row3, text="撤销扫描", command=self.undo_search)
        self.b_undo.pack(side="left")
        Tip(self.b_undo, "撤销返回上次搜索的结果")
        self.count = ttk.Label(row3, text="候选 0")
        self.count.pack(side="left", padx=10)

        pager = ttk.Frame(right)
        pager.pack(side="bottom", fill="x", pady=(6, 0))
        ttk.Button(pager, text="◀ 上一页", command=self.page_prev).pack(side="left")
        ttk.Button(pager, text="下一页 ▶", command=self.page_next).pack(side="left", padx=4)
        self.page_lbl = ttk.Label(pager, text="")
        self.page_lbl.pack(side="left", padx=8)

        self.page_size = ttk.Combobox(pager, values=("50", "100", "200", "500"),
                                      width=5, state="readonly")
        self.page_size.set("100")
        self.page_size.pack(side="right", padx=(4, 0))
        self.page_size.bind("<<ComboboxSelected>>", lambda e: self.set_page_size())
        ttk.Label(pager, text="每页").pack(side="right", padx=(10, 0))
        ttk.Label(pager, text="ms").pack(side="right")
        self.auto_ms = ttk.Entry(pager, width=5)
        self.auto_ms.insert(0, "500")
        self.auto_ms.pack(side="right", padx=2)
        self.auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(pager, text="自动刷新",
                        variable=self.auto).pack(side="right", padx=(10, 2))
        self.b_refresh = ttk.Button(pager, text="刷新值", command=self.refresh_vals)
        self.b_refresh.pack(side="right", padx=(10, 0))
        Tip(self.b_refresh, "手动刷一次当前页的数值（旧值进「上次值」列）")

        # HEX 显示原来单独占一行，把表格往下顶了 20 多 px；改放到按钮行右边
        if self.res_hex is None:
            self.res_hex = tk.BooleanVar(value=False)
        ttk.Checkbutton(row3, text="HEX 显示", variable=self.res_hex,
                        command=self._redraw_rows).pack(side="right")

        wrap = ttk.Frame(right)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        self.tree = ttk.Treeview(wrap, columns=("addr", "old", "val", "bytes"),
                                 show="headings", style="Grid.Treeview")
        self.tree.tag_configure("odd", background="#FFF0F3")
        for c, txt, w in (("addr", "地址", 110), ("old", "上次值", 105),
                          ("val", "当前值", 105), ("bytes", "字节", 120)):
            self.tree.heading(c, text=txt)
            self.tree.column(c, width=w, anchor="center")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", lambda e: self.edit_value())
        self.hit_menu = tk.Menu(self.root, tearoff=0)
        self.hit_menu.add_command(label="修改数值…", command=self.edit_value)
        self.hit_menu.add_command(label="跳转到内存页", command=self.open_hit)
        self.hit_menu.add_command(label="复制地址", command=self.copy_hit_addr)
        self.hit_menu.add_command(label="寻找指针", command=self.ptr_from_hit)
        self.hit_menu.add_command(label="添加到监视列表", command=self.hit_to_watch)
        self.hit_menu.add_command(label="制作金手指…", command=self.hit_to_cheat)
        self.hit_menu.add_separator()
        self.hit_menu.add_command(label="删除该行（从结果里过滤掉）", command=self.delete_hit)
        self.tree.bind("<Button-3>", self.popup_hit)

    # ================================================================== 监视列表
    def _build_watch(self):
        f = self.t_watch

        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="表达式 / 地址").pack(side="left")
        self.w_expr = ttk.Entry(row, width=40)
        self.w_expr.pack(side="left", padx=4, fill="x", expand=True)
        self.w_expr.bind("<Return>", lambda e: self.watch_add())
        ttk.Label(row, text="类型").pack(side="left")
        self.w_type = ttk.Combobox(row, values=list(TYPES), width=10, state="readonly")
        self.w_type.set("4 字节")
        self.w_type.pack(side="left", padx=4)
        ttk.Button(row, text="添加", width=6, command=self.watch_add).pack(side="left")

        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=(6, 0))
        ttk.Button(row2, text="刷新", width=6, command=self.watch_refresh).pack(side="left")
        ttk.Button(row2, text="导入", width=6, command=self.watch_import).pack(side="left", padx=4)
        ttk.Button(row2, text="导出", width=6, command=self.watch_export).pack(side="left")
        ttk.Button(row2, text="清空", width=6, command=self.watch_clear).pack(side="left", padx=4)
        self.w_auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="自动刷新", variable=self.w_auto).pack(side="left", padx=(12, 2))
        self.w_auto_ms = ttk.Entry(row2, width=5)
        self.w_auto_ms.insert(0, "500")
        self.w_auto_ms.pack(side="left")
        ttk.Label(row2, text="ms").pack(side="left", padx=(2, 0))
        self.w_count = ttk.Label(row2, text="共 0 项")
        self.w_count.pack(side="left", padx=10)

        wrap = ttk.Frame(f)
        wrap.pack(fill="both", expand=True, pady=(6, 0))
        self._img_on, self._img_off = self._make_check_images()
        cols = ("refresh", "expr", "addr", "bytes", "type", "val", "hex")
        self.watch_tree = ttk.Treeview(wrap, columns=cols, show="tree headings",
                                       style="Grid.Treeview")
        self.watch_tree.heading("#0", text="锁定")
        self.watch_tree.column("#0", width=52, anchor="center", stretch=False)
        for c, txt, w in (("refresh", "刷新", 56), ("expr", "表达式 / 地址", 205),
                          ("addr", "当前地址", 108), ("bytes", "字节", 102),
                          ("type", "类型", 84), ("val", "值", 92),
                          ("hex", "HEX", 104)):
            self.watch_tree.heading(c, text=txt)
            self.watch_tree.column(c, width=w, anchor="center", stretch=(c == "expr"))
        self.watch_tree.tag_configure("odd", background="#FFF0F3")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.watch_tree.yview)
        self.watch_tree.configure(yscrollcommand=sb.set)
        self.watch_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self.watch_menu = tk.Menu(self.root, tearoff=0)
        self.watch_menu.add_command(label="跳转到内存查看", command=self.watch_jump)
        self.watch_menu.add_command(label="复制地址", command=self.watch_copy)
        self.watch_menu.add_command(label="寻找指针", command=self.ptr_from_watch)
        self.watch_menu.add_command(label="修改数值…", command=self.watch_edit_dialog)
        self.watch_menu.add_command(label="制作金手指…", command=self.watch_to_cheat)
        self.watch_menu.add_separator()
        self.watch_menu.add_command(label="删除该行", command=self.watch_del)
        self.watch_tree.bind("<Button-3>", self.watch_popup)
        self.watch_tree.bind("<Double-1>", self.watch_dclick)
        self.watch_tree.bind("<Button-1>", self.watch_click, add="+")

        self.watch_type_menu = tk.Menu(self.root, tearoff=0)
        for t in TYPES:
            self.watch_type_menu.add_command(
                label=t, command=lambda t=t: self.watch_set_type(t))

    def _build_tabs(self):
        """自绘页签：只改颜色，不影响其它控件的系统主题。"""
        self._tab_pairs = []
        for fr, text in ((self.t_search, "搜索数值"), (self.t_mem, "内存查看"),
                         (self.t_watch, "监视列表"), (self.t_ptr, "寻找指针"),
                         (self.t_cheat, "Cheats"), (self.t_about, "关于")):
            self.nb.add(fr, text)
            outer = tk.Frame(self.tabbar, bg="#c7ccd1")
            outer.pack(side="left", fill="y", padx=(0, 2))
            lb = tk.Label(outer, text=text, font=("Microsoft YaHei UI", 9),
                          padx=15, pady=6, cursor="hand2", bd=0, bg=self._tab_bg)
            lb.pack(padx=(1, 1), pady=(1, 0), fill="both", expand=True)
            for w in (outer, lb):
                w.bind("<Button-1>", lambda e, f=fr: self.nb.select(f))
            self._tab_pairs.append((fr, outer, lb))
        self.nb.bind("<<NotebookTabChanged>>", lambda e: self._sync_tabs())
        self._sync_tabs()

    def _sync_tabs(self):
        cur = self.nb.select()
        if cur == str(self.t_cheat) and not self.bid and self.n \
                and not getattr(self, "_bid_busy", False):
            self.root.after(80, self._bid_scan)      # 切到 Cheats 页时补读一次
        for fr, outer, lb in getattr(self, "_tab_pairs", []):
            if str(fr) == cur:
                outer.config(bg="#d81b5f")
                lb.config(bg=TAB_PINK, fg="#FFFFFF",
                          font=("Microsoft YaHei UI", 9, "bold"))
            else:
                outer.config(bg="#c7ccd1")
                lb.config(bg=self._tab_bg, fg="#333333",
                          font=("Microsoft YaHei UI", 9))

    # ---- 关于
    def _build_about(self):
        f = self.t_about
        bg = ttk.Style().lookup("TFrame", "background") or "#f0f0f0"
        tk.Label(f, text=APP_NAME,
                 font=("Microsoft YaHei UI", 18, "bold"),
                 bg=bg, anchor="center", justify="center").pack(fill="x", pady=(10, 2))
        tk.Label(f, text="v%s　by 露易娘 Ruimusume" % APP_VER, foreground="#6b7684",
                 font=("Microsoft YaHei UI", 10), bg=bg,
                 anchor="center").pack(fill="x", pady=(0, 18))

        body = [
            "这是用 Python 写的、以 Noexes 端口连接 Switch 的工具",
            "在作者 tomvita 的 Breeze Studio 的代码下得到了很多启发",
            "我整合了 Noexes、PointerSearcher-SE、Breeze Studio 三个能组合的实用功能",
        ]
        for line in body:
            tk.Label(f, text=line, font=("Microsoft YaHei UI", 10), bg=bg,
                     justify="center", anchor="center",
                     wraplength=760).pack(fill="x", pady=3)

        pic = self._about_pic(resource_path(os.path.join("img", "img.png")), 170)
        if pic:
            self._about_img = pic          # 防止被回收
            tk.Label(f, image=pic, bg=bg, bd=0).place(relx=1.0, x=-28, y=4, anchor="ne")

        ttk.Separator(f).pack(fill="x", pady=(48, 16))

        def link(parent, text, url):
            lb = tk.Label(parent, text=text, font=("Microsoft YaHei UI", 10, "underline"),
                          fg="#1a6fd4", bg=bg, cursor="hand2")
            lb.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
            return lb

        row1 = tk.Frame(f, bg=bg)
        row1.pack(anchor="w")
        tk.Label(row1, text="源码支持　", font=("Microsoft YaHei UI", 10),
                 bg=bg).pack(side="left")
        link(row1, "tomvita", "https://github.com/tomvita").pack(side="left")

        row2 = tk.Frame(f, bg=bg)
        row2.pack(anchor="w", pady=(6, 0))
        tk.Label(row2, text="开　　发　", font=("Microsoft YaHei UI", 10),
                 bg=bg).pack(side="left")
        link(row2, "露易娘 Ruimusume", "https://github.com/Ruimusume").pack(side="left")

    def _about_pic(self, path, want=170):
        """读头像并裁成圆形；没装 Pillow 就退回方形缩图。"""
        if not os.path.exists(path):
            return None
        try:
            from PIL import Image, ImageDraw, ImageTk
        except Exception:                     # noqa: BLE001
            try:
                img = tk.PhotoImage(file=path)
            except tk.TclError:
                return None
            side = min(img.width(), img.height())
            fac = max(1, side // want)
            if fac > 1:
                img = img.subsample(fac, fac)
            return img
        im = Image.open(path).convert("RGBA")
        side = min(im.size)
        im = im.crop(((im.width - side) // 2, (im.height - side) // 2,
                      (im.width + side) // 2, (im.height + side) // 2))
        im = im.resize((want, want), Image.LANCZOS)
        mask = Image.new("L", (want, want), 0)
        ImageDraw.Draw(mask).ellipse((0, 0, want - 1, want - 1), fill=255)
        im.putalpha(mask)
        return ImageTk.PhotoImage(im)

    # ---- 指针页
    def _build_ptr(self):
        f = self.t_ptr
        conf = self.conf.get("ptr") or {}

        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="地址").pack(side="left")
        self.p_target = ttk.Entry(row, width=13)
        self.p_target.pack(side="left", padx=(4, 8))
        Tip(self.p_target, "要追的值所在的地址；可以从搜索数值/监视列表右键带过来")
        ttk.Label(row, text="类型").pack(side="left", padx=(2, 2))
        self.p_type = ttk.Combobox(row, values=list(TYPES), width=8, state="readonly")
        self.p_type.set(conf.get("type") or "4 字节")
        self.p_type.pack(side="left")

        ttk.Label(row, text="层数(Max Depth)").pack(side="left", padx=(10, 2))
        self.p_depth = ttk.Entry(row, width=4)
        self.p_depth.insert(0, str(conf.get("depth", PTR_DEPTH)))
        self.p_depth.pack(side="left")
        Tip(self.p_depth, "最多往回跳几层（链里有几层指针）")

        for txt, key, dflt, w, tip in (
                ("候选(Offset Num)", "num", PTR_NUM, 4,
                 "每个节点最多保留几条候选指针，= PS-SE 的 Offset Num（Breeze 的 num_offsets）"),
                ("范围(Offset Range)", "range", PTR_RANGE, 7,
                 "每一跳允许的最大偏移，= PS-SE 的 Offset Range（Breeze 的 search_range）。"
                 "链断在这里就加大；窄了找不到，宽了变慢"),
                ("结果数量(Max Chains)", "chains", PTR_CHAINS, 5,
                 "最多显示多少条链；到数量就停")):
            ttk.Label(row, text=txt).pack(side="left", padx=(8, 2))
            e = ttk.Entry(row, width=w)
            v = conf.get(key, dflt)
            e.insert(0, "%X" % v if key in ("range", "last") else str(v))
            e.pack(side="left")
            setattr(self, "p_" + key, e)
            Tip(e, tip)
        self.p_all = tk.BooleanVar(value=bool(conf.get("all", True)))
        self.b_all = ttk.Checkbutton(row, text="全部", variable=self.p_all,
                                     command=self._ptr_all_toggle)
        self.b_all.pack(side="left", padx=(4, 0))
        Tip(self.b_all, "勾上 = 不限数量，全部列出（表最多画前 20000 条，导出的文件是全部）")
        self._ptr_all_toggle()

        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=(6, 0))
        self.b_psearch = ttk.Button(row2, text="搜索", width=8, command=self.ptr_search)
        self.b_psearch.pack(side="left")
        Tip(self.b_psearch, "没索引会自动抓一次（约 10 秒）；0 条会自动加大范围重试；完成后自动验证")
        self.b_pstop = ttk.Button(row2, text="停止", width=6, command=self.ptr_stop_now)
        self.b_pstop.pack(side="left", padx=4)
        ttk.Button(row2, text="清空", width=6, command=self.ptr_clear).pack(side="left")
        self.b_pverify = ttk.Button(row2, text="刷新落地", command=self.ptr_verify)
        self.b_pverify.pack(side="left", padx=(8, 0))
        Tip(self.b_pverify, "用现在的内存把每条链再走一遍，刷新落地地址和值（搜索后会自动做）")
        b_drop = ttk.Button(row2, text="删除无效", width=9,
                            command=self.ptr_drop_invalid)
        b_drop.pack(side="left", padx=(4, 0))
        Tip(b_drop, "把走不通（落地地址为空 / 状态×）的链从结果里删掉；先点「刷新落地」再点它")
        ttk.Button(row2, text="导出结果", width=8, command=self.ptr_export).pack(side="left", padx=(8, 0))
        Tip(row2.winfo_children()[-1], "把当前结果存成文本，可以自己改完再导入")
        ttk.Button(row2, text="导入结果", width=8, command=self.ptr_import).pack(side="left", padx=4)
        Tip(row2.winfo_children()[-1], "读回导出的文本（一行一条指针表达式），导入后按「刷新落地」")
        ttk.Button(row2, text="查看历史搜索", width=11, command=self.ptr_history).pack(side="left", padx=(8, 0))
        Tip(row2.winfo_children()[-1], "每次搜索结果会自动存一份，这里可以重新载入")
        b_sv = ttk.Button(row2, text="保存历史", width=9,
                          command=self.ptr_save_history)
        b_sv.pack(side="left", padx=(4, 0))
        Tip(b_sv, "把当前结果和参数手动存进 ptr/<TID>.txt（搜索时也会自动存）")
        self.ptr_adv = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="高级", variable=self.ptr_adv,
                        command=self._ptr_toggle_adv).pack(side="left", padx=(10, 0))

        self.ptr_advbox = ttk.Frame(f)
        adv = ttk.Frame(self.ptr_advbox)
        adv.pack(fill="x")
        self.b_dump = ttk.Button(adv, text="重新抓取", command=self.ptr_dump)
        self.b_dump.pack(side="left")
        Tip(self.b_dump, "再从 Switch 拉一次指针对（游戏暂停约 10 秒）；平时不用点，搜索会自动抓")
        ttk.Separator(adv, orient="vertical").pack(side="left", fill="y", padx=8)
        b_start = ttk.Button(adv, text="开始", width=6, command=self.ptr_start)
        b_start.pack(side="left")
        Tip(b_start, "逐层模式：从目标地址开始，自己按「下一层」一层层往回走")
        b_step = ttk.Button(adv, text="下一层", width=8, command=self.ptr_step)
        b_step.pack(side="left", padx=4)
        Tip(b_step, "把当前这层展开一层，新链直接进结果表")
        b_ana = ttk.Button(adv, text="看候选", width=8, command=self.ptr_analyse)
        b_ana.pack(side="left")
        Tip(b_ana, "逐层模式下，看下一层要用哪些候选指针，可以删掉不对的")
        ttk.Label(adv, text="时间上限").pack(side="left", padx=(10, 2))
        self.p_budget = ttk.Entry(adv, width=5)
        self.p_budget.insert(0, str(conf.get("budget", PTR_BUDGET)))
        self.p_budget.pack(side="left")
        Tip(self.p_budget, "一次搜索最多跑多少秒，超时就带着已有结果返回；一般不用改")
        ttk.Label(adv, text="秒").pack(side="left", padx=(2, 0))

        frow = ttk.Frame(self.ptr_advbox)
        frow.pack(fill="x", pady=(6, 0))
        ttk.Label(frow, text="过滤").pack(side="left")
        self.f_chk_value = tk.BooleanVar(value=False)
        ttk.Checkbutton(frow, text="数值", variable=self.f_chk_value).pack(side="left", padx=(4, 2))
        self.f_value = ttk.Entry(frow, width=12)
        self.f_value.pack(side="left")
        self.f_type = ttk.Combobox(frow, values=list(TYPES), width=9, state="readonly")
        self.f_type.set(conf.get("ftype") or "4 字节")
        self.f_type.pack(side="left", padx=(4, 0))
        Tip(self.f_type, "按这个宽度读落地地址处的值来比较；整数填十六进制，浮点写小数")
        self.f_chk_prefix = tk.BooleanVar(value=False)
        ttk.Checkbutton(frow, text="基址", variable=self.f_chk_prefix).pack(side="left", padx=(10, 2))
        self.f_prefix = ttk.Entry(frow, width=26)
        self.f_prefix.pack(side="left")
        Tip(self.f_prefix, "只保留头部相同的链，例：main+041F8688 或 [main+041F8688]+4AD0")
        ttk.Button(frow, text="校验并过滤…", command=self.ptr_filter).pack(side="left", padx=(10, 0))

        self.ptr_info = ttk.Label(f, text="", anchor="w")     # 不占位，有提示时才插到表格上方

        wrap = ttk.Frame(f)
        self.ptr_wrap = wrap
        wrap.pack(fill="both", expand=True, pady=(6, 0))
        self.ptr_tree = ttk.Treeview(wrap, columns=("chain", "addr", "val", "hex", "state"),
                                     show="headings", style="Grid.Treeview")
        for c, txt, w in (("chain", "指针表达式", 350), ("addr", "落地地址", 105),
                          ("val", "值", 95), ("hex", "HEX", 105), ("state", "状态", 46)):
            self.ptr_tree.heading(c, text=txt)
            self.ptr_tree.column(c, width=w, anchor="center" if c != "chain" else "w",
                                 stretch=(c == "chain"))
        self.ptr_tree.tag_configure("odd", background="#FFF0F3")
        self.ptr_tree.tag_configure("keep", background="#e6f4ea")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.ptr_tree.yview)
        self.ptr_tree.configure(yscrollcommand=sb.set)
        self.ptr_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.ptr_tree.bind("<Double-1>", lambda e: self.ptr_jump())
        self.ptr_tree.bind("<Button-3>", self.ptr_popup)

        bottom = ttk.Frame(f)
        bottom.pack(fill="x", pady=(4, 0))
        self.ptr_count = ttk.Label(bottom, text="共 0 条链")
        self.ptr_count.pack(side="left")
        self.ptr_level_lbl = ttk.Label(bottom, text="")
        self.ptr_level_lbl.pack(side="left", padx=12)

        self.ptr_menu = tk.Menu(self.root, tearoff=0)
        self.ptr_menu.add_command(label="跳转到内存", command=self.ptr_jump)
        self.ptr_menu.add_command(label="复制链表达式", command=self.ptr_copy_chain)
        self.ptr_menu.add_command(label="添加到监视列表", command=self.ptr_to_watch)
        self.ptr_menu.add_command(label="制作金手指…", command=self.ptr_to_cheat)
        self.ptr_menu.add_separator()
        self.ptr_menu.add_command(label="删除该行", command=self.ptr_del)

    # ---- Cheats 页（纯本地转换，不需要连 Switch）
    def _build_cheats(self):
        f = self.t_cheat

        row = ttk.Frame(f)
        row.pack(fill="x")
        b_add = ttk.Button(row, text="新建金手指…", command=self.cheat_add)
        b_add.pack(side="left")
        Tip(b_add, "弹窗里填：名称、地址（main+ / heap+ / 指针链）、字节、数值、寄存器")
        ttk.Separator(row, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(row, text="导出金手指…", command=self.cheat_export).pack(side="left")
        ttk.Button(row, text="导入金手指…", command=self.cheat_import).pack(side="left", padx=4)
        ttk.Separator(row, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(row, text="删除", width=6, command=self.cheat_del).pack(side="left")
        ttk.Button(row, text="上移", width=6,
                   command=lambda: self.cheat_move(-1)).pack(side="left", padx=4)
        ttk.Button(row, text="下移", width=6,
                   command=lambda: self.cheat_move(1)).pack(side="left")
        ttk.Button(row, text="清空", width=6,
                   command=self.cheat_clear).pack(side="left", padx=4)
        self.c_count = ttk.Label(row, text="共 0 条")
        self.c_count.pack(side="left", padx=12)
        self.c_bid = ttk.Label(row, text="BID -", foreground="#6b7684", cursor="hand2")
        self.c_bid.pack(side="left", padx=8)
        self.c_bid.bind("<Button-1>", lambda e: self._copy_bid())
        Tip(self.c_bid, "连上游戏后自动从 main 模块里读 build-id（点一下复制）；\n导出金手指时默认就用它当文件名，放到 cheats/<BID>.txt")

        body = ttk.Frame(f)
        body.pack(fill="both", expand=True, pady=(6, 0))

        left = ttk.Frame(body, width=356)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)
        self.cheat_tree = ttk.Treeview(left, columns=("name", "n"), show="tree headings",
                                       style="Grid.Treeview", selectmode="browse")
        self.cheat_tree.heading("#0", text="启用")
        self.cheat_tree.column("#0", width=48, minwidth=48, anchor="center", stretch=False)
        if not hasattr(self, "_img_on"):
            self._img_on, self._img_off = self._make_check_images()
        self.cheat_tree.heading("name", text="名称")
        self.cheat_tree.column("name", width=200, minwidth=120, anchor="w", stretch=True)
        self.cheat_tree.heading("n", text="行")
        self.cheat_tree.column("n", width=38, minwidth=38, anchor="center", stretch=False)
        self.cheat_tree.tag_configure("odd", background="#FFF0F3")
        sb = ttk.Scrollbar(left, orient="vertical", command=self.cheat_tree.yview)
        self.cheat_tree.configure(yscrollcommand=sb.set)
        self.cheat_tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.cheat_tree.bind("<<TreeviewSelect>>", lambda e: self.cheat_load())
        self.cheat_tree.bind("<Button-1>", self.cheat_click, add="+")

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))
        hdr = ttk.Frame(right)
        hdr.pack(fill="x")
        ttk.Button(hdr, text="应用修改", command=self.cheat_apply).pack(side="right")
        ttk.Button(hdr, text="添加金手指",
                   command=self.cheat_add_from_editor).pack(side="right", padx=(0, 8))
        wrap = ttk.Frame(right)
        wrap.pack(fill="both", expand=True, pady=(4, 0))
        self.cheat_text = tk.Text(wrap, wrap="none", font=("Microsoft YaHei UI", 9),
                                  undo=True, borderwidth=1, relief="solid")
        tsb = ttk.Scrollbar(wrap, orient="vertical", command=self.cheat_text.yview)
        self.cheat_text.configure(yscrollcommand=tsb.set)
        self.cheat_text.pack(side="left", fill="both", expand=True)
        tsb.pack(side="right", fill="y")

        self.cheat_menu = tk.Menu(self.root, tearoff=0)
        self.cheat_menu.add_command(label="复制代码", command=self.cheat_copy)
        self.cheat_menu.add_separator()
        self.cheat_menu.add_command(label="删除该条", command=self.cheat_del)
        self.cheat_tree.bind("<Button-3>", self._cheat_popup)
        self.cheat_render()
        self._cheat_clear_editor()

    def _cheat_popup(self, ev):
        iid = self.cheat_tree.identify_row(ev.y)
        if iid:
            self.cheat_tree.selection_set(iid)
            self.cheat_menu.tk_popup(ev.x_root, ev.y_root)

    def cheat_render(self):
        tree = self.cheat_tree
        tree.delete(*tree.get_children())
        for i, c in enumerate(self.cheats):
            tree.insert("", "end", iid=str(i), text="",
                        image=(self._img_on if c.get("on") else self._img_off),
                        values=(c["name"], len(c["lines"])),
                        tags=(("odd",) if i % 2 else ()))
        if self.cheat_sel is not None and 0 <= self.cheat_sel < len(self.cheats):
            tree.selection_set(str(self.cheat_sel))
            tree.see(str(self.cheat_sel))
        self.c_count.config(text="共 %d 条" % len(self.cheats))

    def _cheat_pick(self):
        sel = self.cheat_tree.selection()
        if not sel:
            return None
        try:
            i = int(sel[0])
        except ValueError:
            return None
        return i if 0 <= i < len(self.cheats) else None

    def cheat_click(self, ev):
        """点最左边的「启用」格子：临时把这条金手指写到 Switch 上，再点还原。"""
        iid = self.cheat_tree.identify_row(ev.y)
        col = self.cheat_tree.identify_column(ev.x)
        if not iid or col != "#0":
            return
        try:
            i = int(iid)
        except ValueError:
            return
        if 0 <= i < len(self.cheats):
            self.cheat_toggle(i)

    def cheat_toggle(self, i):
        c = self.cheats[i]
        if not self.n:
            messagebox.showinfo("Cheats", "先连接 Switch，才能临时测试这条金手指")
            return
        if c.get("on"):
            saved = list(c.get("saved") or [])

            def job():
                _cheat_restore(self.n, saved)
                return len(saved)

            def done(n):
                c["on"] = False
                c["saved"] = None
                self.cheat_render()
                self.status.config(text="已关闭 %s，还原了 %d 处" % (c["name"], n))
            self.run(job, done, "还原 %s…" % c["name"],
                     on_error=lambda m: messagebox.showerror("还原", m))
        else:
            def job():
                return _cheat_apply(self.n, c["lines"],
                                    getattr(self.n, "main_addr", 0),
                                    getattr(self.n, "heap_addr", 0))

            def done(saved):
                c["on"] = True
                c["saved"] = saved
                self.cheat_render()
                self.status.config(text="已应用 %s（%d 处写入），取消勾选可还原"
                                       % (c["name"], len(saved)))
            self.run(job, done, "应用 %s…" % c["name"],
                     on_error=lambda m: messagebox.showerror("应用", m))

    def cheat_load(self):
        i = self._cheat_pick()
        if i is None:
            self._cheat_clear_editor()
            return
        self.cheat_sel = i
        c = self.cheats[i]
        self.cheat_text.delete("1.0", "end")
        self.cheat_text.insert("1.0", "[%s]\n%s" % (c["name"], "\n".join(c["lines"])))
        self.cheat_tree.see(str(i))

    @staticmethod
    def _parse_editor(text):
        """文本框 → (名称, 代码行)。第一行写 [名称]；每个代码字必须是 8 位十六进制。"""
        name, lines = "", []
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if not name and len(line) >= 2 and line.startswith("[") and line.endswith("]"):
                name = line[1:-1].strip()
                continue
            parts = line.split()
            for p in parts:
                if len(p) != 8 or any(ch not in "0123456789abcdefABCDEF" for ch in p):
                    raise ValueError("这一行不是 8 位十六进制：%s" % raw.strip())
            lines.append(" ".join(p.upper() for p in parts))
        return name, lines

    def _cheat_clear_editor(self):
        """没选中任何条目时，右框什么都不显示。"""
        self.cheat_text.delete("1.0", "end")

    def cheat_add_from_editor(self):
        """把右框里手写的内容作为**新的一条**加到左边；加完清空，方便接着写下一条。"""
        try:
            name, lines = self._parse_editor(self.cheat_text.get("1.0", "end"))
        except ValueError as e:
            messagebox.showerror("Cheats", str(e))
            return
        if not lines:
            self._cheat_clear_editor()
            self.status.config(text="右框已清空，可以写新的一条")
            return
        name = name or "金手指 %d" % (len(self.cheats) + 1)
        self.cheats.append({"name": name, "lines": lines, "on": False, "saved": None})
        self.cheat_sel = None
        sel = self.cheat_tree.selection()
        if sel:
            self.cheat_tree.selection_remove(*sel)
        self.cheat_render()
        self._cheat_clear_editor()
        self.status.config(text="已添加 %s（%d 行）；右框已清空，可以接着写" % (name, len(lines)))

    def cheat_apply(self):
        i = self._cheat_pick()
        if i is None:
            messagebox.showinfo("Cheats", "先在左边选一条")
            return
        if self.cheats[i].get("on"):
            messagebox.showinfo("Cheats", "这条正在临时启用中，先取消勾选（还原）再改")
            return
        try:
            name, lines = self._parse_editor(self.cheat_text.get("1.0", "end"))
        except ValueError as e:
            messagebox.showerror("Cheats", str(e))
            return
        if not lines:
            messagebox.showerror("Cheats", "代码不能是空的")
            return
        name = name or self.cheats[i]["name"]
        self.cheats[i] = {"name": name, "lines": lines}
        self.cheat_sel = i
        self.cheat_render()
        self.status.config(text="已更新：%s（%d 行）" % (name, len(lines)))

    def cheat_add(self, expr="", size=4, value="", name=""):
        """开「制作金手指」弹窗（非模态，主界面照常可用）。"""
        self.nb.select(self.t_cheat)
        dlg = getattr(self, "_cheat_dlg", None)
        if dlg is not None:
            try:
                if dlg.win.winfo_exists():       # 已经开着：换一份预填就行
                    dlg.fill(name, expr, size, value)
                    dlg.win.lift()
                    dlg.win.focus_force()
                    return
            except tk.TclError:
                pass
            self._cheat_dlg = None
        self._cheat_dlg = CheatDialog(self, name=name, expr=expr, size=size, value=value,
                                      on_done=self._cheat_added)
        self._cheat_dlg.show()

    def _cheat_added(self, got):
        self._cheat_dlg = None
        if not got:
            return
        got["on"] = False
        got["saved"] = None
        self.cheats.append(got)
        self.cheat_sel = len(self.cheats) - 1
        self.cheat_render()
        self.cheat_load()
        self.status.config(text="已添加 %s（%d 行）" % (got["name"], len(got["lines"])))

    def main_extent(self):
        """main 模块的连续映射范围 (起, 止)。"""
        if not self.n:
            return 0, 0
        m = getattr(self.n, "main_addr", 0) or 0
        if not m:
            return 0, 0
        end = m
        for r in sorted(self.regions, key=lambda r: r.addr):
            if r.addr <= end < r.end:
                end = max(end, r.end)
        return m, end

    def main_module_extent(self):
        """main 模块自己的范围：从 main_addr 到下一个模块的代码段。

        build-id note 就在本模块 .rodata 的末尾，不往后面的模块里找。
        """
        m, end = self.main_extent()
        if not m:
            return 0, 0
        nxt = [r.addr for r in self.regions
               if r.type == 0x03 and r.perm == 5 and r.addr > m]
        return m, (min(nxt) if nxt else end)

    def bid_regions(self):
        """main 模块里「可读但不可执行」的段（.rodata）——build-id note 在这些段的末尾。

        只扫这几 MB，几百毫秒就出结果；实在找不到再退回整段扫。
        """
        m, end = self.main_module_extent()
        if not m:
            return []
        out = []
        for r in sorted(self.regions, key=lambda r: r.addr):
            if m <= r.addr < end and r.readable and not (r.perm & 4) and r.type in (3, 4):
                out.append((r.addr, min(r.end, end)))
        return out

    def find_bid(self):
        """先扫本模块 .rodata，再退回扫描整个 main 模块；返回 16 位（前 8 字节）文件名用的 BID。"""
        m, end = self.main_module_extent()
        if not m or end <= m:
            return ""
        for lo, hi in self.bid_regions():
            bid = self.n.build_id(lo, hi)
            if bid:
                return bid[:16]
        return self.n.build_id(m, end)[:16]

    def _bid_scan(self):
        if not self.n or getattr(self, "_bid_busy", False):
            return
        self._bid_busy = True
        self.run(self.find_bid, self._bid_scan_done, "读取 build-id…",
                 on_error=lambda m: self._bid_scan_done(""))

    def _bid_scan_done(self, bid):
        self._bid_busy = False
        self._bid_done(bid)

    def _copy_bid(self):
        if not self.bid:
            if self.n:
                self.status.config(text="读取 build-id…")
                self._bid_scan()
            else:
                self.status.config(text="先连接游戏，才能读 BID")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.bid)
        self.status.config(text="已复制 BID：" + self.bid)

    def _bid_done(self, bid):
        # Atmosphere 的文件名只用 build-id 的**前 8 字节**（= 16 位十六进制），
        # note 里那 20 字节的后 4 字节不进文件名。
        bid = (bid or "").upper()
        self.bid = bid[:16]
        label = getattr(self, "c_bid", None)
        if label is not None:
            label.config(text=("BID " + self.bid) if self.bid else "BID -")
        if self.bid:
            self.status.config(text="✓ 已连接；BID %s（导出金手指时用它当文件名）" % self.bid)
        else:
            self.status.config(text="✓ 已连接；没找到 build-id（游戏重启过的话重新连接一次）")

    def addr_expr(self, addr):
        """绝对地址 → main+偏移 / heap+偏移；不在模块里返回 None。"""
        if not self.n or not addr:
            return None
        m = getattr(self.n, "main_addr", 0)
        h = getattr(self.n, "heap_addr", 0)
        if m and m <= addr:
            end = m
            for r in sorted(self.regions, key=lambda r: r.addr):
                if r.addr <= end < r.end:
                    end = max(end, r.end)
            if addr < end:
                return "main+%X" % (addr - m)
        if h and h <= addr:
            return "heap+%X" % (addr - h)
        return None

    def _cheat_from_addr(self, addr, size, raw=None):
        expr = self.addr_expr(addr)
        if not expr:
            messagebox.showinfo(
                "制作金手指",
                "0x%X 不在 main / heap 模块里。\n金手指只能用 main+偏移 或 heap+偏移 表示。"
                % addr)
            return
        raw = raw if raw and len(raw) >= size else None
        value = hexs_plain(unpack(raw, size), size) if raw else ""
        self.cheat_add(expr=expr, size=size, value=value,
                       name="金手指 %d" % (len(self.cheats) + 1))

    def hit_to_watch(self):
        """搜索结果右键 → 添加到监视列表。"""
        sel = self.tree.selection()
        if not sel:
            return
        try:
            addr = int(self.tree.item(sel[0], "values")[0], 16)
        except (ValueError, IndexError, tk.TclError):
            return
        self.watch_add_addr(addr, self.vtype.get())

    def hit_to_cheat(self):
        """搜索结果右键 → 制作金手指。"""
        sel = self.tree.selection()
        if not sel:
            return
        try:
            addr = int(self.tree.item(sel[0], "values")[0], 16)
        except (ValueError, IndexError, tk.TclError):
            return
        size = TYPES.get(self.vtype.get(), 4)
        self._cheat_from_addr(addr, size, self._vals.get(addr))

    def watch_to_cheat(self):
        """监视列表右键 → 制作金手指。"""
        it = self._watch_sel()
        if not it:
            return
        size = TYPES.get(it.get("type"), 4)
        if size not in (1, 2, 4, 8):
            size = 4
        expr = (it.get("expr") or "").strip()
        try:
            parse_chain_full(expr)
        except ValueError:
            expr = self.addr_expr(it.get("addr") or 0) or ""
        raw = it.get("raw")
        value = hexs_plain(unpack(raw, size), size) if raw and len(raw) >= size else ""
        if not expr:
            self.status.config(text="这一项还没解析出可用的地址，先点「刷新」")
            return
        self.cheat_add(expr=expr, size=size, value=value,
                       name="金手指 %d" % (len(self.cheats) + 1))

    def mem_to_watch(self):
        """内存查看右键 → 添加选中地址到监视列表。"""
        if not self.sel:
            messagebox.showinfo("监视列表", "先在内存里点选一个地址")
            return
        self.watch_add_addr(self.sel, self.wtype.get())

    def mem_to_cheat(self):
        """内存查看右键 → 制作金手指（默认 4 字节，值取当前字节）。"""
        if not self.sel:
            messagebox.showinfo("制作金手指", "先在内存里点选一个地址")
            return
        size = 4
        raw = None
        if self._page:
            base, data = self._page
            off = self.sel - base
            if 0 <= off <= len(data) - size:
                raw = data[off:off + size]
        self._cheat_from_addr(self.sel, size, raw)

    def cheat_copy(self):
        i = self._cheat_pick()
        if i is None:
            return
        c = self.cheats[i]
        text = "\n".join(c["lines"])
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.config(text="已复制 %s 的 %d 行" % (c["name"], len(c["lines"])))

    def cheat_del(self):
        i = self._cheat_pick()
        if i is None:
            return
        if self.cheats[i].get("on"):
            messagebox.showinfo("Cheats", "这条正在临时启用中，先取消勾选（还原）再删")
            return
        del self.cheats[i]
        self.cheat_sel = None
        self._cheat_clear_editor()
        self.cheat_render()
        self.status.config(text="已删除一条")

    def cheat_move(self, step):
        i = self._cheat_pick()
        if i is None:
            return
        j = i + step
        if not 0 <= j < len(self.cheats):
            return
        self.cheats[i], self.cheats[j] = self.cheats[j], self.cheats[i]
        self.cheat_sel = j
        self.cheat_render()

    def cheat_clear(self):
        if any(c.get("on") for c in self.cheats):
            messagebox.showinfo("Cheats", "还有临时启用的条目，先全部取消勾选")
            return
        if self.cheats and not messagebox.askyesno("Cheats", "清空全部 %d 条？" % len(self.cheats)):
            return
        self.cheats = []
        self.cheat_sel = None
        self._cheat_clear_editor()
        self.cheat_render()
        self.status.config(text="已清空")

    def cheat_export(self, _tries=0):
        if not self.cheats:
            messagebox.showinfo("Cheats", "列表是空的")
            return
        if not self.bid and self.n:
            if getattr(self, "_bid_busy", False):
                if _tries < 40:                # 后台那次还在读，等它读完再弹保存框
                    self.root.after(250, lambda: self.cheat_export(_tries + 1))
                    return
            else:
                self._bid_busy = True
                self.status.config(text="读取 build-id…")
                self.run(self.find_bid, self._export_after_bid, "读取 build-id…",
                         on_error=lambda m: self._export_after_bid(""))
                return
        self._export_dialog()

    def _export_after_bid(self, bid):
        self._bid_busy = False
        self._bid_done(bid)
        self._export_dialog()

    def _export_dialog(self):
        initial = ("%s.txt" % self.bid) if self.bid else "cheats.txt"
        path = filedialog.asksaveasfilename(
            parent=self.root, title="导出金手指", defaultextension=".txt",
            initialfile=initial,
            filetypes=[("金手指文本", "*.txt"), ("全部文件", "*.*")])
        if not path:
            return
        try:
            text = "\n".join(cheat_block(c["name"], c["lines"]) for c in self.cheats)
            with open(path, "w", encoding="utf-8", newline="\n") as fp:
                fp.write(text)
        except OSError as e:
            messagebox.showerror("导出", str(e))
            return
        self.status.config(text="已导出 %d 条 → %s%s"
                                % (len(self.cheats), path,
                                   ("　放 sd:/atmosphere/contents/%016X/cheats/"
                                    % getattr(self.n, "tid", 0))
                                   if self.bid and getattr(self.n, "tid", 0) else ""))

    def cheat_import(self):
        path = filedialog.askopenfilename(
            parent=self.root, title="导入金手指",
            filetypes=[("金手指文本", "*.txt"), ("全部文件", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8", errors="replace") as fp:
                text = fp.read()
        except OSError as e:
            messagebox.showerror("导入", str(e))
            return
        got = parse_cheat_file(text)
        if not got:
            messagebox.showerror("导入", "没读到 [名称] 开头的代码块")
            return
        for c in got:
            c["on"] = False
            c["saved"] = None
        self.cheats.extend(got)
        self.cheat_sel = len(self.cheats) - len(got)
        self.cheat_render()
        self.status.config(text="导入了 %d 条" % len(got))

    def _ptr_all_toggle(self):
        try:
            self.p_chains.config(state="disabled" if self.p_all.get() else "normal")
        except tk.TclError:
            pass

    def _ptr_toggle_adv(self):
        try:
            if self.ptr_adv.get():
                self.ptr_advbox.pack(fill="x", pady=(6, 0), before=self.ptr_wrap)
            else:
                self.ptr_advbox.pack_forget()
        except tk.TclError:
            pass

    def ptr_info_set(self, text):
        """指针页那行提示：有内容才占位，免得平时空出一大行。"""
        w = getattr(self, "ptr_info", None)
        if w is None:
            return
        text = str(text or "")
        if text:
            w.config(text=text)
            if not w.winfo_manager():
                w.pack(fill="x", pady=(4, 0), before=self.ptr_wrap)
        else:
            w.config(text="")
            if w.winfo_manager():
                w.pack_forget()

    def _ptr_rd(self, w, name, base):
        s = w.get().strip().replace("0x", "").replace("0X", "")
        if not s:
            raise ValueError("「%s」不能为空" % name)
        try:
            return int(s, base)
        except ValueError:
            raise ValueError("「%s」不是合法数字：%s" % (name, s))

    def ptr_params(self):
        p = {"target": self._ptr_rd(self.p_target, "地址", 16),
             "depth": self._ptr_rd(self.p_depth, "层数", 10),
             "range": self._ptr_rd(self.p_range, "范围", 16),
             "num": self._ptr_rd(self.p_num, "候选", 10),
             "chains": self._ptr_rd(self.p_chains, "结果数量", 10),
             "budget": self._ptr_rd(self.p_budget, "时间上限", 10)}
        if p["range"] < 0x10:
            raise ValueError("范围至少 0x10")
        if p["num"] < 1:
            raise ValueError("候选至少 1")
        p["all"] = bool(self.p_all.get())
        if p["all"]:
            p["chains"] = 0          # 0 = 不限
        return p

    def ptr_save_params(self):
        self.conf["ptr"] = {"depth": int(self.p_depth.get() or PTR_DEPTH),
                            "range": int(self.p_range.get() or "%X" % PTR_RANGE, 16),
                            "num": int(self.p_num.get() or PTR_NUM),
                            "chains": int(self.p_chains.get() or PTR_CHAINS),
                            "all": bool(self.p_all.get()),
                            "budget": int(self.p_budget.get() or PTR_BUDGET),
                            "type": self.p_type.get()}
        save_conf(self.conf)

    def ptr_from_header(self):
        a = self._ptr_result
        if not a:
            txt = self.hdr_res.get().strip().replace("0x", "").replace("0X", "")
            try:
                a = int(txt, 16)
            except ValueError:
                a = 0
        if not a:
            self.status.config(text="上面还没有算好的地址，先按「计算」")
            return
        self.ptr_focus(a)

    def ptr_focus(self, addr):
        self.p_target.delete(0, "end")
        self.p_target.insert(0, addr_plain(addr))
        self.nb.select(self.t_ptr)
        self.status.config(text="指针目标 = 0x%X" % addr)

    def ptr_from_hit(self):
        sel = self.tree.selection()
        if not sel:
            return
        try:
            self.ptr_focus(int(sel[0], 16))
        except ValueError:
            pass

    def ptr_from_watch(self):
        it = self._watch_sel()
        if it and it.get("addr"):
            self.ptr_focus(it["addr"])
        else:
            self.status.config(text="这一项还没解析出地址")

    def ptr_from_mem(self):
        a = self.sel or self.cur
        if not a:
            self.status.config(text="先在内存里点一个字节，或先跳转")
            return
        self.ptr_focus(a)

    def _big_endian(self):
        try:
            return bool(self.m_big.get())
        except AttributeError:
            return False

    def _refill(self):
        a = self.sel or self.cur
        if a:
            self._fill_write_value(a)

    def _on_endian(self):
        """端序只影响“视图”（整行倒序），不影响写入。"""
        big = self._big_endian()
        self.status.config(text="视图已切换为%s" % ("大端（整行倒序）" if big
                                                   else "小端（默认）"))
        self._anchor = self._cur = None
        if self._page:
            self.render_page(self._page[0], self._page[1], force=True)
        self._apply_sel()
        draw = getattr(self, "_mv_draw", None)
        if draw:
            try:
                draw()
            except tk.TclError:
                pass

    def _fill_write_value(self, addr):
        if not (self.n and addr):
            return
        size = TYPES[self.wtype.get()]

        def job():
            data, err = self.n.read(addr, size)
            return data if not err and len(data) >= size else b""

        def done(data):
            if not data:
                return
            v = unpack_e(data, size, False)      # Switch 永远是小端；视图开关不影响这里
            self.wval.set("%0*X" % (size * 2, v))

        self.run(job, done, None)

    def _ptr_install(self, ix, note):
        self.ptr_ix = ix
        self.ptr_main = ix.main[0]
        self.ptr_keep = set()
        self.ptr_chains = []
        self.ptr_land = {}
        self.ptr_frontier = []
        self.ptr_level = -1
        self.ptr_blocked = set()
        self.ptr_seen = set()
        self.ptr_render()
        self.ptr_info_set(note)
        self.ptr_level_lbl.config(text="")
        self.status.config(text=note)
        self.prog["value"] = 0

    def ptr_dump(self, then=None):
        if not self.n:
            messagebox.showinfo("指针", "先连接并附加到游戏")
            return
        if self.ptr_busy:
            return
        self.ptr_busy = True
        self.ptr_stop = False
        self.prog.stop()
        self.prog.config(mode="indeterminate")
        self.prog.start(12)
        self.ptr_info_set("正在抓取指针对…（游戏暂停几秒，不写任何文件）")
        self.status.config(text="正在抓取指针对…")
        t0 = time.time()

        def job():
            was = self.n.running
            if was:
                self.n.pause()
            src, dst = array("Q"), array("Q")
            mark = {"n": 0, "last": 0}

            def on_block(block, phase):
                k = len(block) - (len(block) % 16)
                if k:
                    vals = array("Q")
                    vals.frombytes(block[:k])
                    src.extend(vals[0::2])
                    dst.extend(vals[1::2])
                mark["n"] += k
                if mark["n"] - mark["last"] >= (1 << 20):
                    mark["last"] = mark["n"]
                    self.q.put(("status", "抓取 %s：%.1f MB，%d 对"
                                % ("main" if phase == 0 else "heap",
                                   mark["n"] / 1048576.0, len(dst))))

            try:
                main_s, main_e, heap_s, heap_e, total, rc = self.n.dump_ptr(
                    on_block, stop=lambda: self.ptr_stop)
            finally:
                if was:
                    try:
                        self.n.resume()
                    except NxError:
                        pass
            if not total:
                raise NxError("没有收到指针对（rc=%s）" % self.n.rc_text(rc))
            self.q.put(("status", "收到 %d 对，建索引…" % len(dst)))
            ix = PtrIndex()
            ix.build(src, dst, (main_s, main_e), (heap_s, heap_e),
                     progress=lambda k, n: self.q.put(
                         ("prog", 100.0 * k / max(1, n),
                          "建索引 %d / %d" % (k, n))))
            return ix, len(dst), rc, time.time() - t0

        def done(r):
            self.ptr_busy = False
            self.prog.stop()
            self.prog.config(mode="determinate")
            ix, n, rc, sec = r
            note = "✓ 索引就绪：%d 对（%.1f 秒）  main=0x%X  heap=0x%X" \
                   % (n, sec, ix.main[0], ix.heap[0])
            if rc:                      # 中途停止：索引能用，但只扫了一部分
                note += "  ⚠ 提前停止，索引不完整（rc=0x%X）" % rc
            self._ptr_install(ix, note)
            self.prog["value"] = 100
            try:
                self.root.bell()
            except tk.TclError:
                pass
            if then:
                then()
            else:
                messagebox.showinfo("指针", "索引已就绪：%d 个指针对，用时 %.1f 秒。\n\n"
                                           "没有生成任何文件；改参数后直接再按「搜索」即可。"
                                    % (n, sec))

        def fail(msg):
            self.ptr_busy = False
            self.prog.stop()
            self.prog.config(mode="determinate")
            self.prog["value"] = 0
            self.ptr_info_set("× 抓取失败：" + msg.splitlines()[0])
            self.status.config(text="× " + msg.splitlines()[0])
            messagebox.showerror("抓取指针对", msg)

        self.run(job, done, None, on_error=fail)

    def ptr_stop_now(self):
        self.ptr_stop = True
        self.status.config(text="已请求停止…")

    def _ptr_file(self):
        tid = getattr(self.n, "tid", 0) if self.n else 0
        try:
            os.makedirs(PTRDIR, exist_ok=True)
        except OSError:
            pass
        return os.path.join(PTRDIR, ("%016X.txt" % tid) if tid else "unknown.txt")

    def ptr_save_scan(self, chains, p, rng, last, main):
        if not chains:
            return
        head = "# scan %s target=%X depth=%d range=%X last=%X num=%d main=%X count=%d\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), p["target"], p["depth"], rng, last,
            p["num"], main, len(chains))
        try:
            with open(self._ptr_file(), "a", encoding="utf-8") as fp:
                fp.write(head)
                for base, offs in chains:
                    fp.write(chain_text(base, offs) + "\n")
                fp.write("\n")
        except OSError as e:
            self.status.config(text="× 保存搜索历史失败：%s" % e)

    def _dialog(self, win, key, default):
        """所有弹窗统一：相对主窗口定位（默认居中）、挂在主窗口上，并记住尺寸和相对偏移。"""
        root = self.root
        saved = self.conf.get(key) or {}
        if isinstance(saved, str):                 # 旧版存的是绝对坐标，只取尺寸
            saved = {"size": saved.split("+")[0]}
        size = saved.get("size") or default
        try:
            w, h = [int(v) for v in str(size).lower().split("x")]
        except ValueError:
            w, h = 900, 600
        win.transient(root)
        win.geometry("%dx%d" % (w, h))
        place_on_root(win, root, w, h)

        def save():
            try:
                sz = win.geometry().split("+")[0]
                self.conf[key] = {"size": sz}
                save_conf(self.conf)
            except (tk.TclError, ValueError):
                pass

        win.bind("<Configure>",
                 lambda e: win.after(500, save) if e.widget is win else None)
        return save

    def ptr_history(self):
        path = self._ptr_file()
        scans = read_scan_file(path)
        if not scans:
            messagebox.showinfo("寻找指针", "还没有保存过搜索结果。\n搜索一次就会自动存一份。")
            return
        win = tk.Toplevel(self.root)
        win.title("搜索历史 — " + os.path.basename(path))
        self._dialog(win, "win_history", "700x400")
        win.lift()
        win.focus_force()
        bar = ttk.Frame(win, padding=6)
        bar.pack(fill="x")
        ttk.Label(bar, text="双击载入一条；也可框选多条一起载入（合并去重）").pack(side="left")
        ttk.Button(bar, text="关闭", width=7, command=win.destroy).pack(side="right")
        wrap = ttk.Frame(win, padding=(6, 0, 6, 6))
        wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("time", "target", "depth", "num", "range", "last", "count"),
                            show="headings", style="Grid.Treeview", selectmode="extended")
        for c, txt, w in (("time", "时间", 150), ("target", "目标地址", 110),
                          ("depth", "层数", 55), ("num", "候选", 55),
                          ("range", "范围", 75), ("last", "末跳", 65),
                          ("count", "链数", 55)):
            tree.heading(c, text=txt)
            tree.column(c, width=w, anchor="center")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        order = list(reversed(scans))
        for i, s in enumerate(order):
            tree.insert("", "end", iid=str(i),
                        values=(s["stamp"], "%X" % s["target"], s["depth"], s["num"],
                                "%X" % s["range"],
                                ("%X" % s["last"]) if s.get("last") else "",
                                len(s["chains"])))

        def load(ev=None):
            sel = tree.selection()
            if not sel:
                return
            picks = [order[int(i)] for i in sel]
            s = picks[0]
            if len(picks) > 1:
                mains = {p["main"] for p in picks if p["main"]}
                targets = {p["target"] for p in picks}
                if len(mains) > 1 or len(targets) > 1:
                    messagebox.showinfo(
                        "载入",
                        "选中的 %d 条历史参数不一致（目标地址或 main 基址不同）。\n"
                        "载入后会合并在一起，建议先「刷新落地」看哪些还走得通。" % len(picks))
            chains, seen = [], set()          # 多选就合并去重
            total = sum(len(p["chains"]) for p in picks)
            for p in picks:
                for c in p["chains"]:
                    if c not in seen:
                        seen.add(c)
                        chains.append(c)
            self.ptr_chains = chains
            self.ptr_land = {}
            self.ptr_main = s["main"] or self.ptr_main
            self.ptr_level = -1
            self.ptr_frontier = []
            self.ptr_keep = set()
            for wdg, v, hexmode in ((self.p_target, s["target"], True),
                                    (self.p_depth, s["depth"], False),
                                    (self.p_range, s["range"], True),
                                    (self.p_num, s["num"], False)):
                wdg.delete(0, "end")
                wdg.insert(0, "%X" % v if hexmode else str(v))
            self.ptr_render()
            if len(picks) > 1:
                self.ptr_level_lbl.config(text="载入：%d 条历史 → %d 条链%s"
                                               % (len(picks), len(chains),
                                                  "（去重 %d）" % (total - len(chains))
                                                  if total > len(chains) else ""))
                self.status.config(text="已载入 %d 条历史：合并 %d 条 → %d 条链%s"
                                        % (len(picks), total, len(chains),
                                           "（去掉 %d 条重复）" % (total - len(chains))
                                           if total > len(chains) else ""))
            else:
                self.ptr_level_lbl.config(text="载入：%s" % s["stamp"])
                self.status.config(text="已载入 %s 的 %d 条链" % (s["stamp"], len(chains)))
            win.destroy()
            if self.n and self.ptr_chains:
                self.ptr_verify()

        def dclick(ev):
            iid = tree.identify_row(ev.y)      # 双击只载入点中的那一条
            if not iid:
                return
            tree.selection_set(iid)
            load()

        tree.bind("<Double-1>", dclick)
        ttk.Button(bar, text="载入", width=7, command=load).pack(side="right", padx=6)

        # ---- 鼠标拖个框选多行（ttk 的 Treeview 本身不支持橡皮筋选择）
        band = {"win": None, "x0": 0, "y0": 0, "moved": False}

        def band_start(ev):
            band["x0"], band["y0"], band["moved"] = ev.x_root, ev.y_root, False

        def band_move(ev):
            if not band["x0"]:
                return
            x0, y0 = band["x0"], band["y0"]
            x1, y1 = ev.x_root, ev.y_root
            if not band["moved"] and abs(x1 - x0) < 5 and abs(y1 - y0) < 5:
                return
            band["moved"] = True
            w = band["win"]
            if w is None:
                w = tk.Toplevel(tree)
                w.overrideredirect(True)
                w.attributes("-topmost", True)
                try:
                    w.attributes("-alpha", 0.3)
                except tk.TclError:
                    pass
                w.configure(bg=TAB_PINK)
                band["win"] = w
            w.geometry("%dx%d+%d+%d" % (max(1, abs(x1 - x0)), max(1, abs(y1 - y0)),
                                          min(x0, x1), min(y0, y1)))

        def band_end(ev):
            w = band["win"]
            if w is not None:
                try:
                    w.destroy()
                except tk.TclError:
                    pass
                band["win"] = None
            moved, x0, y0 = band["moved"], band["x0"], band["y0"]
            band["x0"] = 0
            if not moved:                   # 只是单击，交给 Treeview 自己处理
                return
            x1, y1 = ev.x_root, ev.y_root
            lo_x, hi_x = min(x0, x1), max(x0, x1)
            lo_y, hi_y = min(y0, y1), max(y0, y1)
            sel = []
            for iid in tree.get_children():
                bb = tree.bbox(iid)
                if not bb:
                    continue
                bx, by, bw, bh = bb
                sx = tree.winfo_rootx() + bx
                sy = tree.winfo_rooty() + by
                if sy + bh >= lo_y and sy <= hi_y and sx + bw >= lo_x and sx <= hi_x:
                    sel.append(iid)
            if sel:
                tree.selection_set(sel)
            else:
                tree.selection_remove(*tree.selection())

        tree.bind("<Button-1>", band_start, add="+")
        tree.bind("<B1-Motion>", band_move, add="+")
        tree.bind("<ButtonRelease-1>", band_end, add="+")

        def delete(ev=None):
            sel = tree.selection()
            if not sel:
                return
            picks = [order[int(i)] for i in sel]
            if not messagebox.askyesno("删除历史",
                                       "删除选中的 %d 条搜索历史？\n\n%s\n\n"
                                       "（会同时从 %s 里删掉）"
                                       % (len(picks),
                                          "\n".join("%s   目标 %X   链 %d 条"
                                                    % (s["stamp"], s["target"], len(s["chains"]))
                                                    for s in picks[:8]) +
                                          ("\n…" if len(picks) > 8 else ""),
                                          os.path.basename(path))):
                return
            drop = {id(x) for x in picks}
            rest = [x for x in scans if id(x) not in drop]
            try:
                write_scan_file(path, rest)
            except OSError as e:
                messagebox.showerror("删除", str(e))
                return
            win.destroy()
            self.status.config(text="已删除 %d 条搜索历史" % len(picks))
            if rest:
                self.ptr_history()          # 重建列表（优先保持与文件一致）

        ttk.Button(bar, text="删除", width=7,
                   command=delete).pack(side="right", padx=(6, 0))
        def open_dir():
            try:
                os.startfile(os.path.dirname(path))
            except (OSError, AttributeError):
                pass

        menu = tk.Menu(win, tearoff=0)
        menu.add_command(label="载入", command=load)
        menu.add_command(label="删除这条历史", command=delete)
        menu.add_separator()
        menu.add_command(label="打开所在文件夹", command=open_dir)

        def popup(ev):
            iid = tree.identify_row(ev.y)
            if not iid:
                return
            if iid not in tree.selection():
                tree.selection_set(iid)
            menu.tk_popup(ev.x_root, ev.y_root)

        tree.bind("<Button-3>", popup)
        tree.bind("<Delete>", delete)

    def ptr_export(self):
        if not self.ptr_chains:
            messagebox.showinfo("寻找指针", "还没有结果可导出")
            return
        try:
            target = int(self.p_target.get().strip().replace("0x", ""), 16)
        except ValueError:
            target = 0
        path = filedialog.asksaveasfilename(
            title="导出指针结果", defaultextension=".txt",
            initialfile=("ptr_%X.txt" % target) if target else "ptr.txt",
            filetypes=[("文本", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            p = self.ptr_params()
        except ValueError:
            p = {"depth": 0, "range": 0, "num": 0}
        head = "# scan %s target=%X depth=%s range=%s num=%s main=%X count=%d\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), target, p.get("depth", 0),
            ("%X" % p["range"]) if p.get("range") else "0", p.get("num", 0),
            self.ptr_main, len(self.ptr_chains))
        try:
            with open(path, "w", encoding="utf-8") as fp:
                fp.write(head)
                for base, offs in self.ptr_chains:
                    fp.write(chain_text(base, offs) + "\n")
        except OSError as e:
            messagebox.showerror("导出", str(e))
            return
        self.status.config(text="已导出 %d 条到 %s"
                                % (len(self.ptr_chains), os.path.basename(path)))

    def ptr_import(self):
        path = filedialog.askopenfilename(
            title="导入指针结果",
            filetypes=[("文本", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        chains, main = [], 0
        scans = read_scan_file(path)
        if scans:
            for s in scans:
                chains.extend(s["chains"])
                main = main or s["main"]
        if not chains:
            try:
                with open(path, encoding="utf-8") as fp:
                    for line in fp:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        try:
                            chains.append(parse_chain_text(line))
                        except ValueError:
                            pass
            except OSError as e:
                messagebox.showerror("导入", str(e))
                return
        if not chains:
            messagebox.showerror("导入", "这个文件里没有能识别的指针表达式")
            return
        self.ptr_chains = chains
        self.ptr_land = {}
        self.ptr_keep = set()
        if main:
            self.ptr_main = main
        self.ptr_render()
        self.status.config(text="已导入 %d 条，按「刷新落地」看现在落在哪" % len(chains))

    def ptr_search(self):
        if self.ptr_busy:
            self.status.config(text="正在抓取指针对，稍等一下再搜…")
            return
        if not self.ptr_ix:
            if not self.n:
                messagebox.showinfo("寻找指针", "还没有索引。\n连上 Switch 点「搜索」会自动抓。")
                return
            self.ptr_dump(then=self.ptr_search)     # 自动抓，抓完直接接着搜
            return
        try:
            p = self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return
        self.ptr_save_params()
        ix = self.ptr_ix
        self.ptr_stop = False
        self.ptr_chains = []
        self.ptr_land = {}
        self.ptr_level = -1
        self.ptr_frontier = []
        self.ptr_keep = set()
        self.ptr_render()

        # 0 条就自动把范围放大 4 倍重试：省得用户去猜参数（末段按范围的 1/32 跟走）
        ladder = []
        r = max(0x800, p["range"])
        while True:
            ladder.append(r)
            if r >= 0x400000 or len(ladder) >= 6:
                break
            r *= 4

        def job():
            t0 = time.time()
            tried = []
            for r in ladder:
                if self.ptr_stop:
                    break
                last = ptr_last_for(r)
                self.q.put(("status", "范围 0x%X：搜索中…" % r))
                ch = ix.chains(p["target"], p["depth"], r, last, p["num"],
                               PTR_MAXNODE, min(p["budget"], 45), p["chains"] or PTR_CHAIN_MAX,
                               stop=lambda: self.ptr_stop)
                tried.append((r, last, len(ch)))
                if ch:
                    return ch, time.time() - t0, r, last, tried
            return [], time.time() - t0, ladder[-1], 0, tried

        def done(r):
            ch, sec, rng, last, tried = r
            self.ptr_chains = ch
            self.ptr_render()
            if ch:
                self.ptr_save_scan(ch, p, rng, last, ix.main[0] if ix.main[0] else self.ptr_main)
                # 把真正命中的参数回填，下次搜索/逐层就不用再猜
                self.p_range.delete(0, "end")
                self.p_range.insert(0, "%X" % rng)
                self.ptr_save_params()
                self.ptr_level_lbl.config(text="整段搜索：%d 条链" % len(ch))
                self.status.config(text="搜索完成：%d 条链，%.1f 秒（范围 0x%X、末段 0x%X）"
                                        % (len(ch), sec, rng, last))
                if self.n:
                    self.ptr_verify()
            else:
                self.ptr_level_lbl.config(text="整段搜索：0 条链")
                self.status.config(
                    text="0 条链（已试到范围 0x%X）。可以再加大范围/候选数，或用「开始+逐层」看候选"
                         % ladder[-1])

        self.run(job, done, "搜索指针链…",
                 on_error=lambda m: messagebox.showerror("指针搜索", m))

    # ---- 逐层（Breeze 的 Start / next depth / Analyse / Delete offset）
    def _ptr_need_index(self, then):
        """没索引时：能连就自动抓，抓完接着干。"""
        if self.ptr_ix:
            return True
        if not self.n:
            messagebox.showinfo("寻找指针", "还没有索引。\n连上 Switch 点「搜索」会自动抓。")
            return False
        if self.ptr_busy:
            self.status.config(text="正在抓取指针对，稍等一下…")
            return False
        self.ptr_dump(then=then)
        return False

    def ptr_start(self):
        if not self._ptr_need_index(self.ptr_start):
            return
        try:
            p = self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return
        self.ptr_save_params()
        self.ptr_frontier = [(p["target"], (), (p["target"],))]
        self.ptr_level = 0
        self.ptr_chains = []
        self.ptr_land = {}
        self.ptr_seen = set()
        self.ptr_blocked = set()
        self.ptr_render()
        self.ptr_level_lbl.config(text="第 0 层：目标 0x%X，按「下一层」开始" % p["target"])
        self.status.config(text="逐层模式已开始，第 0 层（目标地址）")

    def ptr_step(self):
        if not self._ptr_need_index(self.ptr_step):
            return
        if self.ptr_level < 0:
            self.ptr_start()               # 没开始就先开始，这一次直接展开第 1 层
            if self.ptr_level < 0:
                return                     # 参数不对 / 用户取消
        if not self.ptr_frontier:
            self.status.config(text="没有可展开的节点了（已经到顶）")
            return
        try:
            p = self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return
        ix = self.ptr_ix
        frontier = list(self.ptr_frontier)
        blocked = self.ptr_blocked
        level = self.ptr_level

        def job():
            t0 = time.time()
            nxt, found = ix.expand(frontier, p["range"], ptr_last_for(p["range"]),
                                   p["num"], PTR_MAXNODE, blocked)
            new = []
            for key in found:
                if key in self.ptr_seen:
                    continue
                self.ptr_seen.add(key)
                new.append(key)
            return nxt, new, time.time() - t0

        def done(r):
            nxt, new, sec = r
            room = (p["chains"] - len(self.ptr_chains)) if p["chains"] else 10 ** 9
            cut = max(0, len(new) - room)
            if cut:
                new = new[:room]
            self.ptr_frontier = nxt
            self.ptr_level = level + 1
            self.ptr_chains.extend(new)
            self.ptr_render()
            self.ptr_level_lbl.config(text="第 %d 层：%d 个节点，新增 %d 条链（共 %d）"
                                           % (self.ptr_level, len(nxt), len(new),
                                              len(self.ptr_chains)))
            if cut:
                self.status.config(text="第 %d 层完成，已达结果数量，丢掉 %d 条"
                                        % (self.ptr_level, cut))
            else:
                self.status.config(text="第 %d 层完成，%.2f 秒" % (self.ptr_level, sec))
            if new and self.n:
                self.ptr_verify()
            elif not nxt:
                self.status.config(text="第 %d 层：没有更多候选了" % self.ptr_level)

        self.run(job, done, "展开第 %d 层…" % (level + 1),
                 on_error=lambda m: messagebox.showerror("展开", m))

    def ptr_analyse(self):
        if not (self.ptr_ix and self.ptr_frontier):
            messagebox.showinfo("指针", "先按「开始」或「下一层」，有当前层才能分析候选")
            return
        try:
            p = self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return
        ix = self.ptr_ix
        frontier = list(self.ptr_frontier)[:200]

        def job():
            rows = []
            for q, offs, hist in frontier:
                rows.extend(ix.candidates(q, p["range"], ptr_last_for(p["range"]),
                                          p["num"], cap=400))
                if len(rows) >= 4000:
                    break
            return rows

        self.run(job, lambda rows: self._ptr_analyse_win(rows, p), "列出候选…",
                 on_error=lambda m: messagebox.showerror("分析", m))

    def _ptr_analyse_win(self, rows, p):
        win = tk.Toplevel(self.root)
        win.title("候选 — 第 %d 层（%d 个节点）" % (self.ptr_level, len(self.ptr_frontier)))
        self._dialog(win, "win_analyse", "820x480")
        win.lift()
        win.focus_force()
        bar = ttk.Frame(win, padding=6)
        bar.pack(fill="x")
        ttk.Label(bar, text="这里删的是「下一层」还没用上的候选指针；不会删掉下面结果表里已经出来的链。"
                           "（结果的链请在结果表右键「删除该行」）").pack(side="left")
        ttk.Button(bar, text="删除选中", width=9,
                   command=lambda: del_sel()).pack(side="right")
        wrap = ttk.Frame(win, padding=(6, 0, 6, 6))
        wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("node", "off", "src", "zone", "keep"),
                            show="headings", style="Grid.Treeview",
                            selectmode="extended")
        for c, txt, w in (("node", "节点（当前地址）", 150), ("off", "偏移", 90),
                          ("src", "源（指针槽）", 150), ("zone", "区域", 70),
                          ("keep", "状态", 90)):
            tree.heading(c, text=txt)
            tree.column(c, width=w, anchor="center")
        tree.tag_configure("odd", background="#FFF0F3")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        keys = {}
        for i, (q, off, s, is_main, kept) in enumerate(rows):
            iid = str(i)
            keys[iid] = (q, off, s)
            tree.insert("", "end", iid=iid, tags=("odd",) if i % 2 else (),
                        values=(addr_plain(q), "%X" % off, addr_plain(s),
                                "main" if is_main else "heap",
                                "成链" if (is_main and kept) else
                                ("保留" if kept else "超出候选数")))

        def del_sel():
            sel = tree.selection()
            for iid in sel:
                k = keys.get(iid)
                if k:
                    self.ptr_blocked.add(k)
                tree.delete(iid)
            if sel:
                self.status.config(text="已删掉 %d 个候选，回到主窗口按「下一层」生效" % len(sel))

        ttk.Label(win, text="共 %d 条候选（每节点最多列 400 条，总共最多 4000 条）"
                           % len(rows), anchor="w", padding=(8, 0, 8, 6)).pack(fill="x")

    def _ptr_filter_expected(self, size):
        txt = self.f_value.get().strip()
        if not txt:
            return None
        isf = self.f_type.get() in FLOAT_TYPES
        try:
            if isf:
                return pack_val(float(txt), size, True)
            t = txt.replace("0x", "").replace("0X", "")
            return pack_val(int(t, 16), size, False)
        except ValueError:
            raise ValueError("过滤值格式不对：%s" % txt)

    def ptr_filter(self):
        if not (self.n and self.ptr_chains):
            messagebox.showinfo("寻找指针", "先搜索出结果再过滤")
            return
        use_val = self.f_chk_value.get()
        use_pre = self.f_chk_prefix.get()
        if not (use_val or use_pre):
            messagebox.showinfo("寻找指针", "先勾上「数值」或「基址」其中一项")
            return
        size = TYPES.get(self.f_type.get(), 4)
        want = None
        if use_val:
            try:
                want = self._ptr_filter_expected(size)
            except ValueError as e:
                messagebox.showerror("过滤", str(e))
                return
            if not want:
                messagebox.showinfo("过滤", "填一下期望的数值")
                return
        pkey = None
        if use_pre:
            pkey = chain_prefix_key(self.f_prefix.get())
            if not pkey:
                messagebox.showerror("过滤", "基址写法看不懂。\n"
                                             "例：main+041F8688 或 [main+041F8688]+4AD0")
                return
        chains = list(self.ptr_chains)
        main0 = self.ptr_ix.main[0] if self.ptr_ix else self.ptr_main
        if not main0:
            messagebox.showinfo("寻找指针", "没有 main 基址，先连接或搜索一次")
            return
        self.ptr_stop = False

        def job():
            addrs = self._ptr_walk(chains, main0, stop=lambda: self.ptr_stop)
            good = sorted({a for a in addrs if a})
            vals = self.n.read_spans(good, size) if good else {}
            out = []
            for i, (base, offs) in enumerate(chains):
                a = addrs[i]
                raw = vals.get(a) if a else None
                if raw is not None and len(raw) < size:
                    raw = None
                key = chain_key(base, offs)
                base_ok = True if not pkey else key[:len(pkey)] == pkey
                val_ok = True if want is None else (raw is not None and raw == want)
                out.append({"i": i, "chain": (base, offs),
                            "addr": a, "raw": raw,
                            "base_ok": base_ok, "val_ok": val_ok,
                            "pass": base_ok and val_ok})
            return out

        self.run(job, lambda rows: self._ptr_filter_win(rows, use_pre, use_val),
                 "校验并过滤…",
                 on_error=lambda m: messagebox.showerror("过滤", m))

    def _ptr_filter_win(self, rows, use_pre, use_val):
        okn = sum(1 for r in rows if r["pass"])
        win = tk.Toplevel(self.root)
        win.title("过滤报告 — 通过 %d / %d" % (okn, len(rows)))
        self._dialog(win, "win_filter", "980x520")
        win.lift()
        win.focus_force()
        bar = ttk.Frame(win, padding=6)
        bar.pack(fill="x")
        judged = " + ".join([x for x, on in (("基址", use_pre), ("数值", use_val)) if on])
        ttk.Label(bar, text="过滤：%s" % judged).pack(side="left")
        ttk.Button(bar, text="关闭", width=7, command=win.destroy).pack(side="right")
        ttk.Label(win, text="通过 %d / %d 条；绿色 = 保留，红色 = 剔除" % (okn, len(rows)),
                  anchor="w", padding=(8, 0, 8, 4)).pack(fill="x")
        wrap = ttk.Frame(win, padding=(6, 0, 6, 6))
        wrap.pack(fill="both", expand=True)
        tree = ttk.Treeview(wrap, columns=("chain", "addr", "val", "hex", "base", "valuev", "ok"),
                            show="headings", style="Grid.Treeview",
                            selectmode="extended")
        for c, txt, w in (("chain", "指针表达式", 330), ("addr", "落地地址", 105),
                          ("val", "值", 85), ("hex", "HEX", 95),
                          ("base", "基址", 60), ("valuev", "数值", 60),
                          ("ok", "结果", 60)):
            tree.heading(c, text=txt)
            tree.column(c, width=w, anchor="center" if c != "chain" else "w",
                        stretch=(c == "chain"))
        tree.tag_configure("ok", background="#e6f4ea")
        tree.tag_configure("bad", background="#fdecea")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        size = TYPES.get(self.f_type.get(), 4)
        isf = self.f_type.get() in FLOAT_TYPES

        def key_of(col, r):
            if col == "chain":
                return chain_text(*r["chain"])
            if col == "addr":
                return r["addr"]
            if col in ("val", "hex"):
                return r["raw"] or b""
            if col == "base":
                return 1 if r["base_ok"] else 0
            if col == "valuev":
                return 1 if r["val_ok"] else 0
            return 1 if r["pass"] else 0

        def render():
            tree.delete(*tree.get_children())
            for r in rows:
                base, offs = r["chain"]
                raw = r["raw"]
                tree.insert("", "end", iid=str(r["i"]),
                            tags=("ok",) if r["pass"] else ("bad",),
                            values=(chain_text(base, offs),
                                    addr_plain(r["addr"]) if r["addr"] else "-",
                                    fmt_val(raw, size, isf) if raw else "-",
                                    hexs_plain(unpack(raw, size), size) if raw else "-",
                                    ("✓" if r["base_ok"] else "×") if use_pre else "-",
                                    ("✓" if r["val_ok"] else "×") if use_val else "-",
                                    "保留" if r["pass"] else "剔除"))

        st = {"col": None, "desc": False}

        def sort_col(col):
            desc = not (st["col"] == col and st["desc"])
            st["col"], st["desc"] = col, desc
            rows.sort(key=lambda r: key_of(col, r), reverse=desc)
            render()

        for c in ("chain", "addr", "val", "hex", "base", "valuev", "ok"):
            tree.heading(c, command=lambda c=c: sort_col(c))
        render()

        def keep():
            idx = [r["i"] for r in rows if r["pass"]]
            if not idx:
                messagebox.showinfo("过滤", "没有一条通过")
                return
            old_chains, old_land = self.ptr_chains, self.ptr_land
            new_chains, new_land, new_keep = [], {}, set()
            for j, i in enumerate(idx):
                new_chains.append(old_chains[i])
                if i in old_land:
                    new_land[j] = old_land[i]
                new_keep.add(j)
            self.ptr_chains = new_chains
            self.ptr_land = new_land
            self.ptr_keep = new_keep
            self.ptr_render()
            self.status.config(text="过滤后保留 %d 条（已高亮）" % len(new_chains))
            win.destroy()

        ttk.Button(bar, text="保留通过的", width=11,
                   command=keep).pack(side="right", padx=6)

    def _ptr_walk(self, chains, main0, stop=None):
        """按跳分批走链，返回每条链的落地地址（0 = 中间断了）。

        读到的指针值必须落在 Switch 用户地址范围内，否则当垃圾丢掉：
        否则“垃圾值 + 偏移”会超过 64 位，struct.pack 会抛
        "'Q' format requires 0 <= number <= 18446744073709551615"。
        """
        n = len(chains)
        cur = [main0 + b for b, _ in chains]
        live = [True] * n
        step = 0
        while True:
            todo = [i for i in range(n) if live[i] and step < len(chains[i][1])]
            if not todo:
                break
            if stop and stop():
                break
            addrs = sorted({cur[i] for i in todo})

            def prog(i, t, step=step):
                if i and i % 500 == 0:
                    self.q.put(("status", "验证：第 %d 跳，%d / %d 个地址"
                                % (step + 1, i, t)))

            got = self.n.read_spans(addrs, 8, progress=prog)
            for i in todo:
                raw = got.get(cur[i])
                if not raw or len(raw) < 8:
                    live[i] = False
                    continue
                v = struct.unpack("<Q", raw)[0]
                if not (0x10000 <= v < 0x8000000000):
                    live[i] = False
                    continue
                nxt = v + chains[i][1][step]
                if nxt >= 0x8000000000:
                    live[i] = False
                    continue
                cur[i] = nxt
            step += 1
            self.q.put(("status", "验证：第 %d 跳完成，%d / %d 条还能走"
                        % (step, sum(1 for x in live if x), n)))
        return [cur[i] if live[i] else 0 for i in range(n)]

    def ptr_verify(self):
        if not (self.n and self.ptr_chains):
            return
        chains = list(self.ptr_chains)
        main0 = self.ptr_ix.main[0] if self.ptr_ix else self.ptr_main
        if not main0:
            self.status.config(text="没有 main 基址，先连接或搜索一次")
            return
        self.ptr_stop = False
        size = TYPES.get(self.p_type.get(), 4)

        def job():
            t0 = time.time()
            addrs = self._ptr_walk(chains, main0, stop=lambda: self.ptr_stop)
            good = sorted({a for a in addrs if a})
            vals = self.n.read_spans(good, size) if good else {}
            out = {}
            for i, a in enumerate(addrs):
                if not a:
                    out[i] = None
                    continue
                raw = vals.get(a)
                out[i] = (a, raw if raw and len(raw) >= size else None)
            return out, time.time() - t0

        def done(r):
            out, sec = r
            self.ptr_land = out
            self.ptr_render()
            ok = sum(1 for v in out.values() if v)
            self.ptr_count.config(text="共 %d 条链，%d 条已落地（%s）"
                                       % (len(self.ptr_chains), ok,
                                          time.strftime("%H:%M:%S")))
            if ok == len(out) and out:
                self.status.config(text="✓ 刷新落地完成：%d 条链全部走通（%.1f 秒）"
                                        % (len(out), sec))
            else:
                self.status.config(text="✓ 刷新落地完成：%d / %d 条链能走通（%.1f 秒），"
                                        "剩下的可用「删除无效」清掉"
                                        % (ok, len(out), sec))

        self.run(job, done, "刷新落地…",
                 on_error=lambda m: self.status.config(
                     text="× 刷新落地失败：" + m.splitlines()[0]))

    def ptr_drop_invalid(self):
        """把走不通的链（落地地址为空）从结果里删掉。"""
        if not self.ptr_chains:
            messagebox.showinfo("寻找指针", "还没有结果")
            return
        if not self.ptr_land:
            messagebox.showinfo("寻找指针", "还没验证过落地：先点「刷新落地」，或者搜索一次")
            return
        keep, land, drop = [], {}, 0
        for i, chain in enumerate(self.ptr_chains):
            got = self.ptr_land.get(i)
            if got and got[0]:
                land[len(keep)] = got
                keep.append(chain)
            else:
                drop += 1
        if not drop:
            messagebox.showinfo("寻找指针", "没有走不通的链，不用删")
            return
        self.ptr_chains = keep
        self.ptr_land = land
        self.ptr_keep = set()
        self.ptr_render()
        self.status.config(text="已删除 %d 条走不通的链，剩 %d 条" % (drop, len(keep)))

    def ptr_save_history(self):
        """把当前结果和参数手动存进 ptr/<TID>.txt。"""
        if not self.ptr_chains:
            messagebox.showinfo("寻找指针", "还没有结果可保存")
            return
        try:
            p = self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return
        main = (self.ptr_ix.main[0] if self.ptr_ix else 0) or self.ptr_main
        rng = p["range"]
        self.ptr_save_scan(self.ptr_chains, p, rng, ptr_last_for(rng), main)
        self.status.config(text="已保存 %d 条链 → %s"
                                % (len(self.ptr_chains), os.path.basename(self._ptr_file())))

    def ptr_render(self):
        tree = self.ptr_tree
        sel = tree.selection()
        tree.delete(*tree.get_children())
        isf = self.p_type.get() in FLOAT_TYPES
        size = TYPES.get(self.p_type.get(), 4)
        for i, (base, offs) in enumerate(self.ptr_chains[:PTR_SHOW]):
            land = self.ptr_land.get(i)
            if land:
                addr, raw = land
                val = fmt_val(raw, size, isf) if raw else "?"
                hexv = hexs_plain(unpack(raw, size), size) if raw else "-"
                state = "✓" if raw else "×"
            else:
                addr, val, hexv, state = 0, "-", "-", "-"
            tree.insert("", "end", iid=str(i), tags=("keep",) if i in self.ptr_keep
                        else (("odd",) if i % 2 else ()),
                        values=(chain_text(base, offs),
                                addr_plain(addr) if addr else "-", val, hexv, state))
        for iid in sel:
            if tree.exists(iid):
                tree.selection_add(iid)
        n = len(self.ptr_chains)
        self.ptr_count.config(text="共 %d 条链%s"
                                   % (n, "" if n <= PTR_SHOW
                                      else "（表里只画前 %d 条，导出是全部）" % PTR_SHOW))

    def ptr_clear(self):
        self.ptr_chains = []
        self.ptr_land = {}
        self.ptr_frontier = []
        self.ptr_level = -1
        self.ptr_blocked = set()
        self.ptr_keep = set()
        self.ptr_render()
        self.ptr_level_lbl.config(text="")
        self.status.config(text="已清空指针结果")

    def ptr_popup(self, ev):
        iid = self.ptr_tree.identify_row(ev.y)
        if iid:
            self.ptr_tree.selection_set(iid)
            self.ptr_menu.tk_popup(ev.x_root, ev.y_root)

    def _ptr_pick(self):
        sel = self.ptr_tree.selection()
        if not sel:
            return None
        try:
            return int(sel[0])
        except ValueError:
            return None

    def ptr_jump(self):
        i = self._ptr_pick()
        if i is None:
            return
        land = self.ptr_land.get(i)
        if not land or not land[0]:
            self.status.config(text="这条链还没验证过，先在「高级 → 刷新落地」里刷一下")
            return
        self.nb.select(self.t_mem)
        self.goto_addr(land[0])

    def ptr_copy_chain(self):
        i = self._ptr_pick()
        if i is None:
            return
        base, offs = self.ptr_chains[i]
        self.root.clipboard_clear()
        self.root.clipboard_append(chain_text(base, offs))
        self.status.config(text="已复制：" + chain_text(base, offs))

    def ptr_to_watch(self):
        i = self._ptr_pick()
        if i is None:
            return
        base, offs = self.ptr_chains[i]
        self.watch_add_expr(chain_text(base, offs), self.p_type.get())

    def ptr_to_cheat(self):
        """指针结果右键 → 制作金手指（预填链、宽度和当前值）。"""
        i = self._ptr_pick()
        if i is None:
            return
        base, offs = self.ptr_chains[i]
        size = TYPES.get(self.p_type.get(), 4)
        if size not in (1, 2, 4, 8):
            size = 4
        land = self.ptr_land.get(i)
        value = (hexs_plain(unpack(land[1], size), size)
                 if land and land[1] and len(land[1]) >= size else "")
        self.cheat_add(expr=chain_text(base, offs), size=size, value=value,
                       name="金手指 %d" % (len(self.cheats) + 1))

    def ptr_del(self):
        i = self._ptr_pick()
        if i is None:
            return
        del self.ptr_chains[i]
        self.ptr_land = {(k - 1 if k > i else k): v
                         for k, v in self.ptr_land.items() if k != i}
        self.ptr_render()

    @staticmethod
    def _make_check_images():
        """画一对跟 ttk 复选框接近的图标。"""
        on = tk.PhotoImage(width=15, height=15)
        off = tk.PhotoImage(width=15, height=15)
        for img in (on, off):
            img.put("#ffffff", to=(1, 1, 14, 14))
            img.put("#b4b4b4", to=(0, 0, 15, 1))
            img.put("#b4b4b4", to=(0, 14, 15, 15))
            img.put("#b4b4b4", to=(0, 0, 1, 15))
            img.put("#b4b4b4", to=(14, 0, 15, 15))
        for x, y in ((4, 7), (5, 8), (6, 9), (7, 8), (8, 7), (9, 6), (10, 5)):
            on.put("#1a6fd4", to=(x, y, x + 2, y + 2))
        return on, off

    # ---- 基础
    def _watch_fmt(self, it):
        raw = it.get("raw")
        size = TYPES.get(it["type"], 4)
        if not raw or len(raw) < size:
            return ("-", "-", "-")
        return (fmt_val(raw, size, it["type"] in FLOAT_TYPES),
                hexs_plain(unpack(raw, size), size),
                " ".join("%02X" % b for b in raw))

    def watch_render(self):
        sel = self.watch_tree.selection()
        self.watch_tree.delete(*self.watch_tree.get_children())
        for i, it in enumerate(self.watch):
            v, h, b = self._watch_fmt(it)
            self.watch_tree.insert("", "end", iid=str(i), text="",
                                   tags=("odd",) if i % 2 else (),
                                   image=self._img_on if it.get("lock") else self._img_off,
                                   values=("刷新" if it.get("refresh", True) else "暂停",
                                           it["expr"],
                                           addr_plain(it["addr"]) if it.get("addr")
                                           else (it.get("err") or "-"),
                                           b, it["type"], v, h))
        for iid in sel:
            if self.watch_tree.exists(iid):
                self.watch_tree.selection_add(iid)
        self.w_count.config(text="共 %d 项" % len(self.watch))

    def watch_add(self):
        expr = self.w_expr.get().strip()
        if not expr:
            return
        self.watch.append({"expr": expr, "type": self.w_type.get(), "addr": None,
                           "raw": None, "err": "", "lock": False, "refresh": True,
                           "defval": None, "defval_text": "", "fixed": False})
        self.w_expr.delete(0, "end")
        self.watch_render()
        self.watch_refresh()

    def watch_add_addr(self, addr, type_name=None):
        """把绝对地址加进监视列表。

        内存页/搜索结果用的是「当下地址」，直接用绝对地址表达，
        不换算成 main+偏移—— 换算一旦差一段，监视到的就是错地址。
        """
        if not addr:
            return False
        return self.watch_add_expr(addr_plain(addr), type_name)

    def watch_add_expr(self, expr, type_name=None):
        """把一个地址/链加进监视列表（各页右键共用）。"""
        expr = (expr or "").strip()
        if not expr:
            return False
        self.watch.append({"expr": expr, "type": type_name or self.w_type.get(),
                           "addr": None, "raw": None, "err": "", "lock": False,
                           "refresh": True, "defval": None, "defval_text": "",
                           "fixed": False})
        self.watch_render()
        self.watch_refresh()
        self.status.config(text="已添加到监视列表：" + expr)
        return True

    def watch_clear(self):
        self.watch = []
        self.watch_render()

    def _watch_sel(self):
        sel = self.watch_tree.selection()
        if not sel:
            return None
        try:
            return self.watch[int(sel[0])]
        except (ValueError, IndexError):
            return None

    # ---- 单击：锁定 / 刷新 / 类型
    def watch_click(self, ev):
        iid = self.watch_tree.identify_row(ev.y)
        col = self.watch_tree.identify_column(ev.x)
        if not iid:
            return
        try:
            it = self.watch[int(iid)]
        except (ValueError, IndexError):
            return
        if col in ("#0",):
            it["lock"] = not it.get("lock")
            if it["lock"] and it.get("raw"):
                it["defval"] = it["raw"]
            self.watch_render()
            self.status.config(text="%s：%s" % (it["expr"],
                                               "锁定（不再刷新）" if it["lock"] else "解除锁定"))
        elif col == "#1":                    # 刷新 / 暂停
            it["refresh"] = not it.get("refresh", True)
            self.watch_render()
            if it.get("refresh", True):
                self.watch_refresh()
        elif col == "#5":                    # 类型
            self._ctx_watch = it
            self.watch_type_menu.tk_popup(ev.x_root, ev.y_root)

    def watch_set_type(self, t):
        it = getattr(self, "_ctx_watch", None)
        if not it:
            return
        it["type"] = t
        it["raw"] = None
        it["defval"] = None
        self.watch_render()
        self.watch_refresh()

    # ---- 双击：改地址 / 改值
    def watch_dclick(self, ev):
        iid = self.watch_tree.identify_row(ev.y)
        col = self.watch_tree.identify_column(ev.x)
        if not iid:
            return
        try:
            it = self.watch[int(iid)]
        except (ValueError, IndexError):
            return
        if col in ("#2", "#3"):
            self._watch_edit_expr(it, iid, col)
        elif col == "#6":
            self._watch_edit_num(it, iid, "val", False)
        elif col == "#7":
            self._watch_edit_num(it, iid, "hex", True)
        else:
            self.watch_jump()

    def _watch_inline(self, iid, col, var, commit):
        box = self.watch_tree.bbox(iid, col)
        if not box:
            return
        x, y, w, h = box
        ent = ttk.Entry(self.watch_tree, textvariable=var)
        ent.place(x=x, y=y, width=w, height=h)
        ent.focus_set()
        ent.select_range(0, "end")

        def done(e=None):
            ent.destroy()
            commit()

        ent.bind("<Return>", done)
        ent.bind("<FocusOut>", done)
        ent.bind("<Escape>", lambda e: ent.destroy())

    def _watch_edit_expr(self, it, iid, col):
        # 两列互不影响：#3 改「当下地址」（固定住，不再看表达式）；#2 改表达式（恢复按链解析）
        is_addr = col == "#3"
        start = (addr_plain(it["addr"]) if is_addr and it.get("addr") else
                 ("" if is_addr else it["expr"]))
        var = tk.StringVar(value=start)

        def commit():
            t = var.get().strip()
            if not t:
                return
            if is_addr:
                try:
                    a = int(t.replace("0x", "").replace("0X", ""), 16)
                except ValueError:
                    self.status.config(text="地址不是十六进制：" + t)
                    return
                if it.get("fixed") and it.get("addr") == a:
                    return
                it["addr"] = a
                it["fixed"] = True          # 地址固定，表达式列保持原样
                it["err"] = ""
                self.status.config(text="已固定地址 %s（表达式列不再生效）" % addr_plain(a))
            else:
                if t == it["expr"]:
                    return
                it["expr"] = t
                it["fixed"] = False         # 回到按表达式解析
                it["addr"] = None
                it["raw"] = None
                it["err"] = ""
            self.watch_render()
            self.watch_refresh()

        self._watch_inline(iid, col, var, commit)

    def _watch_edit_num(self, it, iid, kind, hexmode):
        if not it.get("addr") and not self.n:
            self.status.config(text="先连接")
            return
        size = TYPES.get(it["type"], 4)
        isf = it["type"] in FLOAT_TYPES
        cur = self.watch_tree.set(iid, "hex" if hexmode else "val")
        if cur in ("-", "?"):
            cur = ""
        var = tk.StringVar(value=cur)
        if hexmode:
            self._hexvar(var, lambda: size * 2, lambda: True)
        elif isf:
            self._hexvar(var, lambda: 20, lambda: False, pad_empty=False,
                         floatfn=lambda: True)
        else:
            self._hexvar(var, lambda: len(str((1 << (8 * size)) - 1)),
                         lambda: False, pad_empty=False)

        def commit():
            txt = var.get().strip()
            if not txt:
                return
            try:
                if hexmode:
                    iv = int(txt.replace("0x", "").replace("0X", "") or "0", 16)
                    data = (iv & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
                    v = unpack_val(data, size, isf)
                elif isf:
                    v = float(txt)
                    data = pack_val(v, size, True)
                else:
                    v = int(txt)
                    if v < 0 or v >= (1 << (8 * size)):
                        raise ValueError
                    data = pack_val(v, size, False)
            except (ValueError, OverflowError):
                self.status.config(text="格式不对或超出 %d 字节范围" % size)
                return
            self._watch_write(it, data, v, size, isf)

        self._watch_inline(iid, kind, var, commit)

    def _watch_write(self, it, data, v, size, isf):
        addr = it["addr"]
        if not addr:
            self.status.config(text="地址还没解析，先点刷新")
            return

        def job():
            self.n.write(addr, data)
            return self.n.read(addr, size, strict=True)[0]

        def done(raw):
            it["raw"] = raw
            it["defval"] = data
            self.watch_render()
            self.status.config(text="已写入 0x%X = %s"
                                  % (addr, ("%g" % v) if isf else hexs(v, size)))

        def fail(msg):
            self.status.config(text="× " + str(msg).splitlines()[0])

        self.run(job, done, "写入 0x%X…" % addr, on_error=fail)

    def watch_edit_dialog(self):
        it = self._watch_sel()
        if not it or not it.get("addr"):
            self.status.config(text="先刷新出地址再改值")
            return
        cur = self.watch_tree.set(str(self.watch.index(it)), "val")
        if cur in ("-", "?"):
            cur = ""
        dlg = tk.Toplevel(self.root)
        dlg.title("修改数值 %s" % fmt_addr(it["addr"]))
        dlg.transient(self.root)
        dlg.resizable(False, False)
        f = ttk.Frame(dlg, padding=12)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="数值").grid(row=0, column=0, sticky="w")
        var = tk.StringVar(value=cur)
        ent = ttk.Entry(f, textvariable=var, width=24)
        ent.grid(row=0, column=1, padx=(6, 0))
        ttk.Label(f, text="类型 %s（整数填十进制或 0x 开头；浮点写小数）"
                          % it["type"]).grid(row=1, column=0, columnspan=2,
                                             sticky="w", pady=(8, 0))

        def ok(e=None):
            txt = var.get()
            dlg.destroy()
            self._watch_apply_text(it, txt)

        bar = ttk.Frame(f)
        bar.grid(row=2, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(bar, text="确定", width=8, command=ok).pack(side="left")
        ttk.Button(bar, text="取消", width=8, command=dlg.destroy).pack(side="left", padx=(8, 0))
        ent.bind("<Return>", ok)
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        dlg.update_idletasks()
        w, h = dlg.winfo_width(), dlg.winfo_height()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        rw, rh = self.root.winfo_width(), self.root.winfo_height()
        dlg.geometry("+%d+%d" % (rx + max(0, (rw - w) // 2),
                                  ry + max(0, (rh - h) // 2)))
        ent.focus_set()

    def _watch_apply_text(self, it, txt):
        size = TYPES.get(it["type"], 4)
        isf = it["type"] in FLOAT_TYPES
        txt = (txt or "").strip()
        try:
            if isf:
                v = float(txt)
                data = pack_val(v, size, True)
            elif txt.lower().startswith("0x"):
                v = int(txt, 16)
                data = pack_val(v, size, False)
            else:
                v = int(txt)
                data = pack_val(v, size, False)
        except (ValueError, OverflowError):
            self.status.config(text="格式不对")
            return
        self._watch_write(it, data, v, size, isf)

    # ---- 刷新（锁定行只写不读；暂停行跳过）
    def watch_refresh(self):
        if not self.n or not self.watch:
            return
        if self._watch_busy:
            self._watch_pending = True      # 新加的行等这一轮跑完再刷
            return
        items = list(self.watch)

        def job():
            res = []
            for it in items:
                size = TYPES.get(it["type"], 4)
                if it.get("fixed") and it.get("addr"):
                    a = it["addr"]          # 地址列被手动改过：直接用这个地址，不看表达式
                else:
                    expr = it["expr"].strip()
                    try:
                        if all(c in "0123456789abcdefABCDEFxX" for c in expr):
                            a = int(expr, 16)
                        else:
                            a = self.eval_pointer(expr)
                    except Exception as e:                 # noqa: BLE001
                        res.append((it, None, None, str(e)[:40]))
                        continue
                if it.get("lock"):
                    if not it.get("defval") and it.get("defval_text"):
                        try:
                            v, sz, isf = self._watch_parse(it, it["defval_text"])
                            it["defval"] = pack_val(v, sz, isf)
                        except ValueError:
                            it["defval"] = None
                    if it.get("defval"):
                        try:
                            self.n.write(a, it["defval"])
                        except Exception:              # noqa: BLE001
                            pass
                        res.append((it, a, it["defval"], ""))
                        continue
                if not it.get("refresh", True):
                    res.append((it, a, it.get("raw"), ""))
                    continue
                try:
                    d = self.n.read(a, size, strict=True)[0]
                except Exception:                      # noqa: BLE001
                    res.append((it, a, None, "读失败"))
                    continue
                res.append((it, a, d, ""))
            return res

        def done(res):
            self._watch_busy = False
            for it, a, d, err in res:
                it["addr"], it["raw"], it["err"] = a, d, err
            self.watch_render()
            self.status.config(text="监视列表已刷新（%d 项）" % len(res))
            if self._watch_pending:
                self._watch_pending = False
                self.watch_refresh()

        def fail(msg):
            self._watch_busy = False
            self.status.config(text="× " + str(msg).splitlines()[0])
            if self._watch_pending:
                self._watch_pending = False

        self._watch_busy = True
        self.run(job, done, "刷新监视列表…", on_error=fail)

    def _watch_parse(self, it, txt):
        size = TYPES.get(it["type"], 4)
        isf = it["type"] in FLOAT_TYPES
        txt = (txt or "").strip()
        if not txt:
            raise ValueError("空值")
        if isf:
            return float(txt), size, True
        if txt.lower().startswith("0x"):
            return int(txt, 16), size, False
        return int(txt, 10), size, False

    # ---- 导入 / 导出
    def watch_import(self):
        path = filedialog.askopenfilename(
            title="导入监视列表", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        added = 0
        try:
            with open(path, encoding="utf-8", errors="ignore") as fp:
                for line in fp:
                    line = line.rstrip("\r\n")
                    if not line.strip() or line.lstrip().startswith("#"):
                        continue
                    parts = [p.strip() for p in line.split("\t")]
                    expr = parts[0] if parts else ""
                    if not expr:
                        continue
                    code = parts[1] if len(parts) > 1 else ""
                    typ = CODE_TYPES.get(code, code if code in TYPES else "4 字节")
                    mode = (parts[2] if len(parts) > 2 else "").lower()
                    dflt = parts[3] if len(parts) > 3 else ""
                    self.watch.append({"expr": expr, "type": typ, "addr": None,
                                       "raw": None, "err": "",
                                       "lock": mode in ("lock", "锁定"),
                                       "refresh": mode not in ("hold", "暂停"),
                                       "defval": None, "defval_text": dflt})
                    added += 1
        except OSError as e:
            messagebox.showerror("导入", str(e))
            return
        self.watch_render()
        self.watch_refresh()
        self.status.config(text="已导入 %d 条" % added)

    def watch_export(self):
        if not self.watch:
            self.status.config(text="列表是空的")
            return
        path = filedialog.asksaveasfilename(
            title="导出监视列表", defaultextension=".txt", initialfile="watchlist.txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fp:
                fp.write("# Switch RAM Search watchlist\n")
                fp.write("# expr<TAB>type<TAB>mode<TAB>default\n")
                fp.write("# type: u8/u16/u32/u64/f32/f64   mode: refresh/hold/lock\n")
                for it in self.watch:
                    dflt = ""
                    if it.get("defval"):
                        try:
                            v = unpack_val(it["defval"], TYPES.get(it["type"], 4),
                                           it["type"] in FLOAT_TYPES)
                            dflt = ("%g" % v) if it["type"] in FLOAT_TYPES else ("0x%X" % v)
                        except Exception:                  # noqa: BLE001
                            dflt = ""
                    mode = "lock" if it.get("lock") else (
                        "refresh" if it.get("refresh", True) else "hold")
                    fp.write("%s\t%s\t%s\t%s\n"
                             % (it["expr"], TYPE_CODES.get(it["type"], "u32"), mode, dflt))
        except OSError as e:
            messagebox.showerror("导出", str(e))
            return
        self.status.config(text="已导出 %d 条" % len(self.watch))

    def watch_popup(self, ev):
        iid = self.watch_tree.identify_row(ev.y)
        if not iid:
            return
        self.watch_tree.selection_set(iid)
        self.watch_menu.tk_popup(ev.x_root, ev.y_root)

    def watch_jump(self):
        it = self._watch_sel()
        if not it:
            return
        if not it.get("addr"):
            self.status.config(text="这一项还没解析出地址，先点「刷新」")
            return
        self.nb.select(self.t_mem)
        self.goto_addr(it["addr"], keep_text=False)

    def watch_copy(self):
        it = self._watch_sel()
        if not it or not it.get("addr"):
            return
        s = addr_plain(it["addr"])
        self.root.clipboard_clear()
        self.root.clipboard_append(s)
        self.status.config(text="已复制 " + s)

    def watch_del(self):
        it = self._watch_sel()
        if not it:
            return
        self.watch.remove(it)
        self.watch_render()

    def _auto_watch(self, ms):
        if not self.watch or self._watch_busy:
            return
        if time.time() - self._last_auto_watch < ms / 1000.0:
            return
        self._last_auto_watch = time.time()
        self.watch_refresh()
    def _build_mem(self):
        f = self.t_mem
        # ---- 左：控制区（固定宽，不会被挤掉）
        left = ttk.Frame(f, width=360)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)

        ttk.Label(left, text="地址").pack(anchor="w")
        r1 = ttk.Frame(left)
        r1.pack(fill="x", pady=(2, 8))
        self.addr = ttk.Entry(r1, width=18)
        self.addr.insert(0, "0")
        self.addr.pack(side="left", fill="x", expand=True)
        self.addr.bind("<Return>", lambda e: self.goto())
        ttk.Button(r1, text="跳转", width=5, command=self.goto).pack(side="left", padx=(4, 0))

        ttk.Label(left, text="指针表达式").pack(anchor="w")
        self.ptr = ttk.Entry(left, width=34)
        self.ptr.pack(fill="x", pady=(2, 2))
        self.ptr.bind("<Return>", lambda e: self.goto_ptr())
        ttk.Button(left, text="解析并跳转", command=self.goto_ptr).pack(anchor="w", pady=(0, 8))

        ttk.Separator(left).pack(fill="x", pady=10)
        ttk.Label(left, text="写入数值").pack(anchor="w")
        r4 = ttk.Frame(left)
        r4.pack(fill="x", pady=(2, 4))
        self.wtype = ttk.Combobox(r4, values=list(TYPES), width=7, state="readonly")
        self.wtype.set("4 字节")
        self.wtype.pack(side="left")
        self.wtype.bind("<<ComboboxSelected>>",
                        lambda e: (self._wpad(), self._refill()))
        self.wval = tk.StringVar()
        self._wpad = self._hexvar(self.wval, self._wval_len, lambda: True)
        self.wvalue = ttk.Entry(r4, width=18, textvariable=self.wval)
        self.wvalue.pack(side="left", padx=4, fill="x", expand=True)
        self.wvalue.bind("<FocusOut>", self._wpad)
        self.wvalue.bind("<Return>", self._wpad)
        self._wpad()
        ttk.Button(r4, text="写入", width=5, command=self.poke).pack(side="left", padx=(0, 2))

        hdr2 = ttk.Frame(left)
        hdr2.pack(fill="x", pady=(10, 0))
        ttk.Label(hdr2, text="选中内容").pack(side="left")
        ttk.Button(hdr2, text="复制", width=5,
                   command=self._copy_selinfo).pack(side="right")
        self.selinfo_on = tk.BooleanVar(value=False)
        ttk.Checkbutton(hdr2, text="启用", variable=self.selinfo_on,
                        command=self._toggle_selinfo).pack(side="right", padx=(0, 8))
        sw = ttk.Frame(left)
        sw.pack(fill="both", expand=True, pady=(2, 0))
        self.selinfo = tk.Text(sw, height=8, width=30, font=("Microsoft YaHei UI", 9), wrap="word",
                               borderwidth=1, relief="solid", background="#fbfbfc")
        ssb = ttk.Scrollbar(sw, orient="vertical", command=self.selinfo.yview)
        self.selinfo.configure(yscrollcommand=ssb.set)
        self.selinfo.pack(side="left", fill="both", expand=True)
        ssb.pack(side="right", fill="y")
        self._clear_sel_box()

        # ---- 右：内存显示
        right = ttk.Frame(f)
        right.pack(side="left", fill="both", expand=True)

        holder = ttk.Frame(right)
        holder.pack(side="right", fill="y", padx=(20, 8))
        hexwrap = ttk.Frame(holder, width=570)
        hexwrap.pack(side="left", fill="y")
        hexwrap.pack_propagate(False)

        mtop = ttk.Frame(hexwrap)
        mtop.pack(fill="x", pady=(0, 2), padx=(0, 18))
        self.mem_sel = ttk.Label(mtop, text="选中：-", anchor="w")
        self.mem_sel.pack(side="left")
        self.m_auto = tk.BooleanVar(value=False)
        self.m_auto_ms = ttk.Entry(mtop, width=5)
        self.m_auto_ms.insert(0, "500")
        self.m_big = tk.BooleanVar(value=False)
        self.m_big_chk = ttk.Checkbutton(mtop, text="切换端序", variable=self.m_big,
                                         command=self._on_endian)
        ttk.Button(mtop, text="内存查看", width=8,
                   command=self.mem_view).pack(side="right")
        self.m_big_chk.pack(side="right", padx=(8, 0))
        ttk.Label(mtop, text="ms").pack(side="right", padx=(2, 0))
        self.m_auto_ms.pack(side="right")
        ttk.Checkbutton(mtop, text="自动刷新",
                        variable=self.m_auto).pack(side="right", padx=(0, 6))
        Tip(self.m_big_chk, "默认小端。勾上后内存按大端显示（整行倒序、列头地址跟着倒）；不影响写入")

        self.hexhead = tk.Label(hexwrap, text=hex_head(0), font=MONO, anchor="w",
                                width=79, bg="#1b1f27", fg="#8fa6c0",
                                padx=0, pady=0, borderwidth=0, highlightthickness=0)
        self.hexhead.pack(anchor="w")

        hwrap = ttk.Frame(hexwrap)
        hwrap.pack(fill="both", expand=True, pady=(0, 6))
        self.hexbox = tk.Text(hwrap, font=MONO, wrap="none", bg="#0f1115", fg="#d7dae0",
                              height=22, width=79, padx=0, pady=0, borderwidth=0,
                              highlightthickness=0)
        self.hexbox.pack(side="left", fill="both")
        vsb = ttk.Scrollbar(hwrap, orient="vertical", command=self.hexbox.yview)
        self.hexbox.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self.mem_sb = vsb
        vsb.bind("<ButtonRelease-1>", lambda e: self._sb_release())

        col = ttk.Frame(holder)
        col.pack(side="left", fill="y", padx=(6, 0))
        self.nav_btns = []

        def nav(txt, delta, pady):
            b = ttk.Button(col, text=txt, width=3,
                           command=lambda d=delta: self.mem_move(d))
            b.pack(fill="x", pady=pady)
            self.nav_btns.append(b)

        nav("▲", -0x1000, (0, 2))
        nav("↑", -16, 2)
        ttk.Frame(col).pack(fill="both", expand=True)
        nav("↓", 16, 2)
        nav("▼", 0x1000, (2, 0))
        self.hexbox.bind("<MouseWheel>", self.on_wheel)
        self.hexbox.bind("<Shift-MouseWheel>", self.on_wheel_page)
        self._mem_reset()
        self.hexbox.tag_configure("hexsel", background=SEL_BG, foreground="#ffffff")
        self.hexbox.tag_configure("edit", background="#7a4a00", foreground="#ffd479")
        self.hexbox.tag_configure("chg", background="#12572a", foreground="#a6f3b0")
        self._anchor = None
        self._cur = None
        self._edit_buf = ""
        self._edit_addr = None
        self._edits = {}
        self._flash = {}
        self.hexbox.bind("<Key>", self.on_key)
        self.hexbox.bind("<Button-1>", self.on_press)
        self.hexbox.bind("<B1-Motion>", self.on_drag)
        self.hexbox.bind("<Control-c>", self.copy_hex)
        self.hexbox.bind("<Control-C>", self.copy_hex)
        self.hexbox.bind("<<Copy>>", self.copy_hex)
        self.hexbox.bind("<Control-v>", self.paste_hex)
        self.hexbox.bind("<Control-V>", self.paste_hex)
        self.hexbox.bind("<<Paste>>", self.paste_hex)
        self.mem_menu = tk.Menu(self.root, tearoff=0)
        self.mem_menu.add_command(label="复制地址", command=self.copy_sel_addr)
        self.mem_menu.add_separator()
        self.mem_menu.add_command(label="寻找指针", command=self.ptr_from_mem)
        self.mem_menu.add_command(label="添加到监视列表", command=self.mem_to_watch)
        self.mem_menu.add_command(label="制作金手指…", command=self.mem_to_cheat)
        self.hexbox.bind("<Button-3>", self.popup_mem)
        self.root.bind_all("<Control-c>", self._global_copy, add="+")
        self.root.bind_all("<Control-v>", self._global_paste, add="+")

    def _global_paste(self, ev=None):
        w = self.root.focus_get()
        if isinstance(w, (tk.Entry, tk.Text, ttk.Entry, ttk.Combobox)):
            return None
        if self.nb.select() != str(self.t_mem):
            return None
        return self.paste_hex()

    # ---- 粘贴一段十六进制到选中位置
    def paste_hex(self, ev=None):
        if not self.n:
            return "break"
        try:
            txt = self.root.clipboard_get()
        except tk.TclError:
            return "break"
        s = txt
        for junk in ("0x", "0X", "\n", "\r", "\t", " ", ",", "-", "_", "|"):
            s = s.replace(junk, "")
        digits = "".join(c for c in s if c in "0123456789abcdefABCDEF")
        if len(digits) < 2:
            self.status.config(text="剪贴板里没有十六进制字节")
            return "break"
        if len(digits) % 2:
            self.status.config(text="十六进制位数是奇数（%d），无法按字节对齐" % len(digits))
            return "break"
        data = bytes.fromhex(digits)
        if len(data) > 0x1000:
            self.status.config(text="一次最多粘贴 4096 字节（当前 %d）" % len(data))
            return "break"
        addr = self._edit_addr
        if addr is None:
            addr = self.sel if self.sel is not None else self.cur
        self.write_block(addr, data)
        return "break"

    def write_block(self, addr, data, on_done=None):
        def job():
            old = self.n.read(addr, len(data), strict=True)[0]
            self.n.write(addr, data)
            return old

        def done(old):
            for i, v in enumerate(data):
                self._edits[addr + i] = v
            self._patch_block(addr, data)
            self._edit_addr = addr + len(data)
            self._select_byte(self._edit_addr)
            self._apply_sel()
            head = " ".join("%02X" % b for b in old[:8]) + ("…" if len(data) > 8 else "")
            self.status.config(text="已写入 %d 字节 @0x%X（原来 %s）"
                                  % (len(data), addr, head))
            if on_done:
                on_done()

        self.run(job, done, "写 %d 字节 @0x%X …" % (len(data), addr))

    def _global_copy(self, ev=None):
        """兜底：焦点不在 hexbox 时 Ctrl+C 也能复制选区。
        但如果焦点在输入框（用户可能正在复制自己填的地址/值），就不捣乱。"""
        w = self.root.focus_get()
        if w is not None:
            try:
                if w.winfo_toplevel() is not self.root:
                    return None      # 焦点在弹窗里，交给弹窗自己处理
            except tk.TclError:
                pass
        if isinstance(w, (tk.Entry, tk.Text, ttk.Entry, ttk.Combobox)):
            return None
        if not self._sel_chars():
            return None
        return self.copy_hex()

    # ---- 选区块：按「字节」抓，只落在 HEX 列里，不碰左边地址和右边 ASCII
    def _idx(self, ev):
        line, col = self.hexbox.index("@%d,%d" % (ev.x, ev.y)).split(".")
        return (int(line), max(HEX_START, min(HEX_END, int(col))))

    @staticmethod
    def _byte_of(col):
        return max(0, min(15, (col - HEX_START) // 3))

    @staticmethod
    def _chars(a, b):
        """两个 (行, 字节序) → 字符区间，首尾都吸附到字节边界。"""
        (l1, k1), (l2, k2) = (a, b) if a <= b else (b, a)
        return (l1, HEX_START + 3 * k1), (l2, HEX_START + 3 * k2 + 2)

    def _sel_chars(self):
        if self._anchor and self._cur:
            return self._chars(self._anchor, self._cur)
        t = self.hexbox.tag_ranges("sel")        # 键盘选择也兜得住
        if len(t) == 2:
            la, ca = [int(x) for x in self.hexbox.index(t[0]).split(".")]
            lb, cb = [int(x) for x in self.hexbox.index(t[1]).split(".")]
            return ((la, max(HEX_START, min(HEX_END, ca))),
                    (lb, max(HEX_START, min(HEX_END, cb))))
        return None

    def _apply_sel(self):
        self.hexbox.tag_remove("hexsel", "1.0", "end")
        rng = self._sel_chars()
        if not rng:
            return
        (s1, c1), (s2, c2) = rng
        for ln in range(s1, s2 + 1):
            a = c1 if ln == s1 else HEX_START
            b = c2 if ln == s2 else HEX_END
            if b > a:
                self.hexbox.tag_add("hexsel", "%d.%d" % (ln, a), "%d.%d" % (ln, b))

    def on_press(self, ev):
        if not self._mem_ready:
            return "break"
        line, col = self._idx(ev)
        self._anchor = (line, self._byte_of(col))
        self._cur = self._anchor
        self._apply_sel()
        self.pick(ev)
        self._edit_addr = self.sel
        self._edit_buf = ""
        self.hexbox.focus_set()      # 返回 break 会阻止默认的获取焦点，得手动给
        return "break"

    # ---- 选中字节后直接敲十六进制改值
    def on_key(self, ev):
        if not self._mem_ready:
            return "break"
        if ev.state & 0x4:            # 带 Ctrl / Alt 的一律放行（Ctrl+C 等）
            return None
        if ev.keysym == "Escape":
            self._edit_buf = ""
            self.status.config(text="已取消输入")
            return "break"
        if ev.keysym in ("BackSpace", "Delete"):
            self._edit_buf = ""
            self.status.config(text="已清空输入缓冲")
            return "break"
        if self._edit_addr is None:
            return "break"
        c = ev.char
        if not c or c not in "0123456789abcdefABCDEF":
            return "break"
        self._edit_buf += c.upper()
        if len(self._edit_buf) >= 2:
            val = int(self._edit_buf[:2], 16)
            self._edit_buf = ""
            self.write_byte(self._edit_addr, val)
        else:
            self.status.config(text="0x%X ← %s_ （再敲一位就写入）"
                                  % (self._edit_addr, self._edit_buf))
        return "break"

    def write_byte(self, addr, val):
        if not self.n:
            return
        self._edit_addr = addr + 1      # 立刻指向下一个字节，快速连敲不会写到同一处

        def job():
            old = self.n.read(addr, 1, strict=True)[0][0]
            self.n.poke(addr, val, 1)
            return old

        def done(old):
            self._edits[addr] = val
            self._patch(addr, val)       # 页面上的 hex/ASCII 立刻跟着变
            self.status.config(text="0x%X：%02X → %02X" % (addr, old, val))
            self._select_byte(self._edit_addr)
            self._apply_sel()

        self.run(job, done, "写 0x%X …" % addr)

    def _patch(self, addr, val):
        self._patch_block(addr, bytes((val,)))
        self._apply_sel()

    def _patch_block(self, addr, data):
        """就地改掉页面上的 hex 和 ASCII，不重画整页。"""
        if not self._page:
            return
        base, page = self._page
        buf = bytearray(page)
        self.hexbox.config(state="normal")
        for i, v in enumerate(data):
            off = addr - base + i
            if not (0 <= off < len(buf)):
                continue
            buf[off] = v
            ln, k = off // 16 + 1, self._dcol(off)
            c0 = HEX_START + 3 * k
            self.hexbox.delete("%d.%d" % (ln, c0), "%d.%d" % (ln, c0 + 2))
            self.hexbox.insert("%d.%d" % (ln, c0), "%02X" % v)
            self.hexbox.delete("%d.%d" % (ln, ASC_START + k),
                               "%d.%d" % (ln, ASC_START + k + 1))
            self.hexbox.insert("%d.%d" % (ln, ASC_START + k),
                               chr(v) if 32 <= v < 127 else ".")
        self.hexbox.config(state="disabled")
        self._page = (base, bytes(buf))   # 缓存也同步，免得自动刷新时被旧值盖回去
        hook = getattr(self, "_mv_apply", None)
        if hook:
            try:
                hook(addr, bytes(data))
            except tk.TclError:
                pass
        self._apply_edits()

    def _select_byte(self, a):
        """把选中框挪到指定字节（只在当前页范围内）。"""
        if not self._page:
            return
        base, data = self._page
        off = a - base
        if 0 <= off < len(data):
            self._anchor = self._cur = (off // 16 + 1, self._dcol(off))
            self._show_sel(a)

    def _dcol(self, off):
        """字节偏移 → 显示列（大端视图下整行倒序）。"""
        k = off % 16
        return 15 - k if self._big_endian() else k

    def _apply_edits(self):
        self.hexbox.tag_remove("edit", "1.0", "end")
        if not self._page:
            return
        base, data = self._page
        for a in self._edits:
            off = a - base
            if 0 <= off < len(data):
                ln, k = off // 16 + 1, self._dcol(off)
                c0 = HEX_START + 3 * k
                self.hexbox.tag_add("edit", "%d.%d" % (ln, c0),
                                    "%d.%d" % (ln, c0 + 2))

    def on_drag(self, ev):
        if not self._anchor or not self._mem_ready:
            return "break"
        line, col = self._idx(ev)
        self._cur = (line, self._byte_of(col))
        self._apply_sel()
        self._show_sel()
        return "break"

    # ---- 复制（HEX 不带 ASCII，方便粘到别处用）
    def sel_bytes(self):
        rng = self._sel_chars()
        if not rng:
            return []
        (l1, c1), (l2, c2) = rng
        out = []
        for ln in range(l1, l2 + 1):
            line = self.hexbox.get("%d.0" % ln, "%d.end" % ln)
            a = c1 if ln == l1 else HEX_START
            b = c2 if ln == l2 else HEX_END
            if len(line) > b:
                h = line[a:b]
            else:
                h = line[a:] if len(line) > a else ""
            out.append(h.replace(" ", ""))
        return out

    def copy_hex(self, ev=None, fmt="space"):
        chunks = self.sel_bytes()
        raw = "".join(chunks)
        if not raw:
            self.status.config(text="没选中内容（先在 HEX 区拖一下，剪贴板未变）")
            return "break"
        if fmt == "ascii":
            (l1, c1), (l2, c2) = self._sel_chars()
            parts = []
            for ln in range(l1, l2 + 1):
                line = self.hexbox.get("%d.0" % ln, "%d.end" % ln)
                a = c1 if ln == l1 else HEX_START
                b = c2 if ln == l2 else HEX_END
                k0 = max(0, (a - HEX_START + 2) // 3)
                k1 = min(16, -(-(b - HEX_START) // 3))
                parts.append(line[ASC_START + k0:ASC_START + k1])
            txt = "".join(parts)
        elif fmt == "cont":
            txt = raw
        else:
            txt = " ".join(raw[i:i + 2] for i in range(0, len(raw), 2))
        self.root.clipboard_clear()
        self.root.clipboard_append(txt)
        self.status.config(text="已复制 %d 字节（%s）"
                              % (len(raw) // 2, "ASCII" if fmt == "ascii" else "HEX"))
        return "break"

    def copy_sel_addr(self):
        if self.sel is None:
            self.status.config(text="先点一个字节")
            return
        s = addr_plain(self.sel)
        self.root.clipboard_clear()
        self.root.clipboard_append(s)
        self.status.config(text="已复制地址 %s" % s)

    def popup_mem(self, ev):
        try:                      # 右键也把鼠标下的字节选中，这样“寻找指针/加监视”用的是它
            line, col = self._idx(ev)
            k = self._byte_of(col)
            off_k = 15 - k if self._big_endian() else k
            self.sel = self._buf_start + (line - 1) * 16 + off_k   # 用页首址，不是 cur
            self._anchor = self._cur = (line, k)
            self._apply_sel()
            self._show_sel(self.sel)
        except (tk.TclError, ValueError):
            pass
        self.mem_menu.tk_popup(ev.x_root, ev.y_root)

    # ---- 线程
    def run(self, fn, done=None, busy="处理中…", on_error=None):
        if busy:
            self.status.config(text=busy)

        def work():
            try:
                r = fn()
            except (NxError, ValueError) as e:
                self.q.put(("err", on_error, str(e)) if on_error else ("status", "× %s" % e))
                return
            except OSError as e:
                self.q.put(("err", on_error, "连接错误：%s" % e) if on_error
                           else ("status", "× 连接错误：%s" % e))
                return
            except Exception as e:                # noqa: BLE001
                import traceback
                traceback.print_exc()
                msg = "%s: %s" % (type(e).__name__, e)
                self.q.put(("err", on_error, msg) if on_error
                           else ("status", "× " + msg))
                return
            if done:
                self.q.put(("done", done, r))
            else:
                self.q.put(("status", "完成"))

        threading.Thread(target=work, daemon=True).start()

    def pump(self):
        while True:
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            try:
                if item[0] == "page":
                    self.refreshing = False
                    if item[1] == self._buf_start and item[2]:
                        self.render_page(item[1], item[2])
                elif item[0] == "status":
                    self.status.config(text=item[1])
                elif item[0] == "prog":
                    self.prog["value"] = item[1]
                    self.status.config(text=item[2])
                elif item[0] == "done":
                    item[1](item[2])
                elif item[0] == "err":
                    item[1](item[2])
            except Exception:                     # noqa: BLE001
                pass
        self.root.after(60, self.pump)

    def progress(self, done, total, extra=0):
        self.q.put(("prog", 100.0 * done / max(1, total),
                    "%.1f / %.1f MB   %.0f%%   命中 %d"
                    % (done / (1 << 20), total / (1 << 20),
                       100.0 * done / max(1, total), extra)))

    # ---- 连接
    def connect(self):
        if self.n:
            return
        try:
            self.n = Nx(self.ip.get().strip())
        except NxError as e:
            messagebox.showerror("连接", str(e))
            return
        self.conf["ip"] = self.ip.get().strip()
        save_conf(self.conf)
        self.info.config(text="已连接，附加中…")
        self.b_conn.config(state="disabled")
        self.b_disc.config(state="normal")

        def done(r):
            pid, regs = r
            self.regions = regs
            self.bid = ""
            self.info.config(text="TID %016X  main=0x%X  heap=0x%X"
                                  % (getattr(self.n, "tid", 0),
                                     self.n.main_addr, self.n.heap_addr))
            lo, hi = self.main_range()
            self.refresh_scopes()
            self.scope.set(SC_ALL)
            self.on_scope()
            if self.ptr_ix and self.n.main_addr and self.ptr_ix.main[0] != self.n.main_addr:
                self.ptr_ix = None       # 游戏重启了，旧索引作废，下次搜索自动重抓
                self.ptr_info_set("索引已过期（游戏重启，地址变了），下次搜索会自动重抓")
                self.ptr_level_lbl.config(text="")
            self.status.config(text="✓ 已成功连接上 Switch，并已附加到游戏")
            self._mem_reset()      # 不自动读 main，等用户自己跳转
            if self.watch:
                self.watch_refresh()   # 连接前就加过的监视项，连上后自动补读
            self.root.after(120, self._bid_scan)     # 顺手把 build-id 读出来，导出时当文件名

        def fail(msg):
            self.status.config(text="× " + msg.splitlines()[0])
            messagebox.showerror("附加失败", msg + "\n\n" +
                                 "\n".join(getattr(self.n, "diag", [])))

        self.run(lambda: self.n.prepare(resume=True), done, "附加并枚举映射…", on_error=fail)

    def disconnect(self):
        if self.n:
            try:
                self.n.close()
            except OSError:
                pass
        self.n = None
        self.bid = ""
        was_on = sum(1 for c in self.cheats if c.get("on"))
        for c in self.cheats:
            c["on"] = False
            c["saved"] = None
        if was_on:
            self.cheat_render()
        label = getattr(self, "c_bid", None)
        if label is not None:
            label.config(text="BID -")
        self._mem_reset()
        self.b_conn.config(state="normal")
        self.b_disc.config(state="disabled")
        self.info.config(text="未连接")
        self.status.config(text="已断开" + (
            "（%d 条临时金手指没来得及还原）" % was_on if was_on else ""))

    def on_close(self):
        """关窗口时把 IP 和窗口位置记下来。"""
        try:
            self.conf["ip"] = self.ip.get().strip()
            self.conf["geometry"] = self.root.geometry()
            try:
                self.ptr_save_params()
            except (ValueError, tk.TclError):
                pass
            save_conf(self.conf)
        finally:
            try:
                if self.n:
                    self.n.close()
            except (OSError, NxError):
                pass
            self.root.destroy()

    # ---- 范围
    def show_range(self):
        """范围提示文字已去掉，保留空方法以免改动其它调用点。"""
        pass

    def main_range(self):
        """main 所在的那一片：从 main 起，把相邻（含 64 KB 以内间隔）的可读段并进来。"""
        main = getattr(self.n, "main_addr", 0) if self.n else 0
        if not main:
            return 0, 0
        end = main
        for r in sorted(self.regions, key=lambda x: x.addr):
            if not r.readable or r.end <= end:
                continue
            if r.addr - end > 0x10000:
                if r.addr > end:
                    break
                continue
            end = r.end
        if end == main:
            end = min(main + 0x2000000, 0x8000000000)
        return main, min(end, main + 0x4000000)

    def refresh_scopes(self):
        """映射变了就刷一下下拉和左侧表（下拉项固定，和 JNoExs 的 RangeType 一致）。"""
        self.scope["values"] = SCOPES
        if self.scope.get() not in SCOPES:
            self.scope.set(SCOPES[0])
        self.refresh_region_table()
        self.on_scope()

    def refresh_region_table(self):
        self.meminfo.delete(*self.meminfo.get_children())
        self._region_rows = []
        mlo, mhi = self.main_range()
        for r in sorted(self.regions, key=lambda x: x.addr):
            if not r.readable:
                continue
            i = len(self._region_rows)
            self._region_rows.append(r)
            typ = "Main" if (mlo and mlo <= r.addr < mhi) else type_name(r.type)
            self.meminfo.insert("", "end", iid=str(i),
                                values=(typ, "0x%X" % r.addr, "0x%X" % r.end,
                                        perm_name(r.perm)))

    def _typed(self, ev=None):
        """手改了起/止就把它当成新的 Range，之后切走再切回不会丢。"""
        try:
            lo = int(self.lo.get().strip(), 16)
            hi = int(self.hi.get().strip(), 16)
        except ValueError:
            return
        if hi > lo:
            self._picked = (lo, hi)
            self.show_range()

    def popup_region(self, ev):
        iid = self.meminfo.identify_row(ev.y)
        if not iid:
            return
        try:
            self._ctx_region = self._region_rows[int(iid)]
        except (IndexError, ValueError):
            return
        self._suppress = True          # 别让选中事件把范围又改一遍
        self.meminfo.selection_set(iid)
        self.root.after(200, lambda: setattr(self, "_suppress", False))
        self.region_menu.tk_popup(ev.x_root, ev.y_root)

    def _apply_range(self, lo, hi):
        if self._locked:
            return
        self.scope.set(SC_RANGE)
        self._picked = (lo, hi)
        self.lo.delete(0, "end")
        self.lo.insert(0, "0x%X" % lo)
        self.hi.delete(0, "end")
        self.hi.insert(0, "0x%X" % hi)
        self.show_range()

    def region_to_mem(self):
        r = self._ctx_region
        if not r:
            return
        self.nb.select(self.t_mem)
        self.goto_addr(r.addr, keep_text=False)

    def region_set_range(self):
        r = self._ctx_region
        if not r:
            return
        self._apply_range(r.addr, r.end)
        self.status.config(text="搜索范围 = 0x%X - 0x%X（%s）"
                              % (r.addr, r.end, mb(r.size)))

    def region_set_lo(self):
        r = self._ctx_region
        if not r:
            return
        try:
            hi = int(self.hi.get().strip(), 16)
        except ValueError:
            hi = r.end
        if hi <= r.addr:
            hi = r.end
        self._apply_range(r.addr, hi)
        self.status.config(text="起点 = 0x%X（%s）" % (r.addr, type_name(r.type)))

    def region_set_hi(self):
        r = self._ctx_region
        if not r:
            return
        try:
            lo = int(self.lo.get().strip(), 16)
        except ValueError:
            lo = r.addr
        if r.end <= lo:
            lo = r.addr
        self._apply_range(lo, r.end)
        self.status.config(text="终点 = 0x%X（%s）" % (r.end, type_name(r.type)))

    def pick_region(self, ev=None):
        """点左侧映射表的某一行：切到 Range，并把起/止填成这一段的开头和结尾。"""
        if self._suppress or self._locked:
            return
        sel = self.meminfo.selection()
        if not sel:
            return
        try:
            r = self._region_rows[int(sel[0])]
        except (IndexError, ValueError):
            return
        self.scope.set(SC_RANGE)
        self._picked = (r.addr, r.end)
        self.lo.delete(0, "end")
        self.lo.insert(0, "0x%X" % r.addr)
        self.hi.delete(0, "end")
        self.hi.insert(0, "0x%X" % r.end)
        self.show_range()

    def popup_hit(self, ev):
        iid = self.tree.identify_row(ev.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self.hit_menu.tk_popup(ev.x_root, ev.y_root)

    def copy_hit_addr(self):
        sel = self.tree.selection()
        if not sel:
            return
        a = self.tree.item(sel[0], "values")[0]
        self.root.clipboard_clear()
        self.root.clipboard_append(a)
        self.status.config(text="已复制地址 %s" % a)

    def on_scope(self):
        if self._locked:
            return
        """切范围时把起/止框刷新成这个范围真实的开头和结尾。"""
        sc = self.scope.get()
        if sc != SC_RANGE:
            try:
                ws = self.scope_windows()
            except (ValueError, AttributeError):
                ws = []
            if ws:
                self.lo.delete(0, "end")
                self.lo.insert(0, "0x%X" % min(a for a, _ in ws))
                self.hi.delete(0, "end")
                self.hi.insert(0, "0x%X" % max(b for _, b in ws))
        elif sc == SC_RANGE:
            rng = self._picked or self.main_range()
            if rng and rng[0]:
                self.lo.delete(0, "end")
                self.lo.insert(0, "0x%X" % rng[0])
                self.hi.delete(0, "end")
                self.hi.insert(0, "0x%X" % rng[1])
        self.show_range()

    def sync_cond(self):
        """变动类条件不需要输值，把「值 / HEX / 至」全部置灰。"""
        cond = self.cond.get()
        need_val = cond not in CHANGE_CONDS
        st = "normal" if need_val else "disabled"
        try:
            self.value.config(state=st)
            self.value2.config(state="normal" if cond == C_BTW else "disabled")
            if not self._locked:
                self.vtype.config(state="disabled" if self._scanning else "readonly")
        except tk.TclError:
            pass
        self._sync_hex_enabled()

    def scope_windows(self):
        sc = self.scope.get()
        if sc == SC_RANGE:
            lo = int(self.lo.get().strip(), 16)
            hi = int(self.hi.get().strip(), 16)
            if hi <= lo:
                raise ValueError("止址要比起址大")
            return [(lo, hi)]
        heap = [(r.addr, r.end) for r in self.regions if r.type == 0x05 and r.readable]
        if sc == SC_HEAP:
            return merge_ranges(heap)
        if sc == SC_TLS:
            return merge_ranges([(r.addr, r.end) for r in self.regions
                                 if r.type == 0x0C and r.readable])
        if sc == SC_MAINHEAP:
            lo, hi = self.main_range()
            return merge_ranges(heap + ([(lo, hi)] if lo else []))
        # 全部可读写：只有同时可读可写的段
        return merge_ranges([(r.addr, r.end) for r in self.regions
                             if r.readable and (r.perm & 3) == 3])

    # ---- 扫窗口
    # ---- 搜索
    def value_of(self, box):
        t = box.get().strip().replace(" ", "")
        if not t:
            raise ValueError("空值")
        if self._is_float():
            return float(t)
        return int(t, 16) if self.is_hex.get() else int(t, 10)

    def _lock_type(self, locked):
        """首次搜索后锁定类型，只有重置才放开（和 CE 一致）。"""
        try:
            self.vtype.config(state="disabled" if locked else "readonly")
        except tk.TclError:
            pass

    def _scan_state(self, running):
        """扫描中：两个搜索按钮置灰、取消亮起；结束后首次搜索是否可用看是否已锁定。"""
        self._scanning = running
        try:
            self.b_first.config(state="disabled" if (running or self._locked) else "normal")
            self.b_next.config(state="disabled" if running else "normal")
            self.b_cancel.config(state="normal" if running else "disabled")
        except tk.TclError:
            pass

    def _lock_scope(self, locked):
        """首次搜索后范围也不能再改，直到重置。"""
        try:
            self.scope.config(state="disabled" if locked else "readonly")
            self.lo.config(state="disabled" if locked else "normal")
            self.hi.config(state="disabled" if locked else "normal")
        except tk.TclError:
            pass

    def do_cancel(self):
        """取消当前正在跑的一轮（搜索 / 再次筛选 / 读值），不影响已有结果。"""
        self.stop = True
        self.status.config(text="已发出取消，当前这一轮会停在中途")

    def clear(self):
        self.hits = []
        self._vals = {}
        self._prev_vals = {}
        self.page_no = 0
        self.hist = []
        self._locked = False
        self._lock_type(False)
        self._lock_scope(False)
        self._scan_state(False)
        self.tree.delete(*self.tree.get_children())
        self.count.config(text="候选 0")
        self.page_lbl.config(text="第 0 / 0 页")

    def do_search(self):
        if not self.n:
            messagebox.showinfo("未连接", "先点连接")
            return
        size = TYPES[self.vtype.get()]
        cond = self.cond.get()
        value = None
        value2 = None
        try:
            value = self.value_of(self.value)
            value2 = (self.value_of(self.value2)
                      if self.value2.get().strip() else None)
            ws = self.scope_windows()
        except ValueError as e:
            messagebox.showerror("参数", "值/范围格式不对：%s" % e)
            return
        if not ws:
            messagebox.showinfo("范围", "没有可搜索的窗口（先选「全部可读写」或「Main 和 Heap」范围）")
            return
        if cond == C_BTW and value2 is None:
            messagebox.showerror("参数", "「介于」需要在右边再填一个值")
            return
        if cond in CHANGE_CONDS:
            messagebox.showerror("条件", "「%s」需要先有一轮结果，请用「再次搜索」" % cond)
            return

        # HEX 勾选单向同步到结果表的 HEX 显示（不改反向）
        self.res_hex.set(bool(self.is_hex.get()))
        self._locked = True
        self._lock_type(True)        # 类型锁死，避免后续再次搜索对不上
        self._lock_scope(True)

        def job():
            try:
                self.n.pause()
            except NxError:
                pass
            try:
                return search(self.n, ws, size, value, cond, value2,
                              align=bool(self.align.get()),
                              progress=self.progress, stop=lambda: self.stop,
                              fkind=self._is_float())
            finally:
                try:
                    self.n.resume()
                except NxError:
                    pass

        def done(r):
            self._scan_state(False)
            hits, vals = r
            self.hist.append((list(self.hits), dict(self._prev_vals), dict(self._vals)))
            self._prev_vals = dict(vals)
            self._vals = dict(vals)
            self.page_no = 0
            self.hits = hits
            self.show_hits(size, vals)
            self.q.put(("prog", 100.0, "搜索完成：%d 个候选（%d 段 / %s）"
                        % (len(hits), len(ws), mb(sum(b - a for a, b in ws)))))

        def fail(msg):
            self._scan_state(False)
            self._lock_type(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self.stop = False
        self.prog["value"] = 0
        self._scan_state(True)
        self.run(job, done, "搜索中…", on_error=fail)

    def show_hits(self, size, vals=None):
        """只渲染当前页；值先显 ?，再后台补上本页的值。"""
        if vals is not None:
            self._vals.update(vals)
        rows, total = self.page_rows()
        self.tree.delete(*self.tree.get_children())
        for i, a in enumerate(rows):
            self._row(a, size, i)
        self.count.config(text="候选 %d" % len(self.hits))
        self.page_lbl.config(text="第 %d / %d 页（每页 %d 条）"
                                  % (self.page_no + 1, total, self._page_size()))
        if vals is None and self.n and rows:
            self.fetch_vals(size, rows)

    def _page_size(self):
        try:
            return max(1, int(self.page_size.get()))
        except (ValueError, AttributeError):
            return 100

    def page_count(self):
        ps = self._page_size()
        return max(1, (len(self.hits) + ps - 1) // ps)

    def page_rows(self):
        ps = self._page_size()
        total = self.page_count()
        self.page_no = min(max(0, self.page_no), total - 1)
        return self.hits[self.page_no * ps:(self.page_no + 1) * ps], total

    def set_page_size(self):
        self.page_no = 0
        self.show_hits(TYPES[self.vtype.get()])

    def page_prev(self):
        if self.page_no > 0:
            self.page_no -= 1
            self.show_hits(TYPES[self.vtype.get()])

    def page_next(self):
        if self.page_no < self.page_count() - 1:
            self.page_no += 1
            self.show_hits(TYPES[self.vtype.get()])

    def delete_hit(self):
        """从结果里删掉选中行，后面的候选自动补到本页。"""
        sel = self.tree.selection()
        if not sel:
            return
        try:
            a = int(self.tree.item(sel[0], "values")[0], 16)
        except (ValueError, IndexError):
            return
        if a not in self.hits:
            return
        self.hist.append((list(self.hits), dict(self._prev_vals), dict(self._vals)))
        self.hits.remove(a)
        self.show_hits(TYPES[self.vtype.get()])
        self.status.config(text="已删除 0x%X，剩 %d 个" % (a, len(self.hits)))

    def _row(self, a, size, idx=None):
        iid = "0x%X" % a
        if self.tree.exists(iid):
            self.tree.delete(iid)
        self.tree.insert("", "end", iid=iid, values=self._row_vals(a, size),
                         tags=("odd",) if (idx or 0) % 2 else ())

    def _refresh_rows(self, size):
        """只就地改值，不重建行，所以选中状态不会丢。"""
        for a in self.page_rows()[0]:
            iid = "0x%X" % a
            if self.tree.exists(iid):
                self.tree.item(iid, values=self._row_vals(a, size))

    def edit_value(self):
        sel = self.tree.selection()
        if not sel:
            return
        try:
            addr = int(self.tree.item(sel[0], "values")[0], 16)
        except (ValueError, IndexError):
            return
        self.value_dialog(addr)

    def value_dialog(self, addr):
        """修改数值弹窗：输入框 + HEX 勾选 + 字节长度 + 确定/取消。"""
        if not self.n:
            self.status.config(text="先连接")
            return
        top = tk.Toplevel(self.root)
        top.title("修改数值 %s" % fmt_addr(addr))
        top.transient(self.root)
        top.resizable(False, False)
        f = ttk.Frame(top, padding=12)
        f.pack(fill="both", expand=True)

        ttk.Label(f, text="地址").grid(row=0, column=0, sticky="w")
        tk.Label(f, text=fmt_addr(addr), font=MONO).grid(row=0, column=1, columnspan=2, sticky="w")

        ttk.Label(f, text="数值").grid(row=1, column=0, sticky="w", pady=(10, 0), padx=(0, 6))
        var = tk.StringVar()
        ent = ttk.Entry(f, textvariable=var, width=22)
        ent.grid(row=1, column=1, sticky="we", pady=(10, 0))

        hexv = tk.BooleanVar(value=bool(self.res_hex and self.res_hex.get()))
        chk = ttk.Checkbutton(f, text="HEX", variable=hexv)
        chk.grid(row=1, column=2, sticky="w", padx=(8, 0), pady=(10, 0))

        ttk.Label(f, text="字节").grid(row=2, column=0, sticky="w", pady=(8, 0), padx=(0, 6))
        sizev = tk.StringVar(value=self.vtype.get())
        cbox = ttk.Combobox(f, textvariable=sizev, values=list(TYPES), width=8,
                            state="readonly")
        cbox.grid(row=2, column=1, sticky="w", pady=(8, 0))

        def max_digits():
            if sizev.get() in FLOAT_TYPES:
                return 32
            size = TYPES[sizev.get()]
            return size * 2 if hexv.get() else len(str((1 << (8 * size)) - 1))

        # 输入时就按字节长度限制（HEX → 位数，十进制 → 最大位数，浮点 → 不限制）
        pad = self._hexvar(var, max_digits, lambda: hexv.get(), pad_empty=False,
                           floatfn=lambda: sizev.get() in FLOAT_TYPES)

        def refit(*a):
            var.set(var.get())      # 触发 trim，去掉不合法的字符/超长部分
            pad()
            try:
                chk.config(state="disabled" if sizev.get() in FLOAT_TYPES else "normal")
            except tk.TclError:
                pass

        chk.configure(command=refit)
        cbox.bind("<<ComboboxSelected>>", lambda e: refit())

        btns = ttk.Frame(f)
        btns.grid(row=3, column=0, columnspan=3, sticky="e", pady=(14, 0))

        def ok(ev=None):
            pad()
            txt = var.get().strip()
            if not txt:
                messagebox.showerror("数值", "请输入数值", parent=top)
                return
            size = TYPES[sizev.get()]
            isf = sizev.get() in FLOAT_TYPES
            try:
                v = float(txt) if isf else int(txt, 16 if hexv.get() else 10)
            except ValueError:
                messagebox.showerror(
                    "数值", "格式不对（%s）"
                    % ("浮点" if isf else ("十六进制" if hexv.get() else "十进制")),
                    parent=top)
                return
            if not isf and (v < 0 or v >= (1 << (8 * size))):
                messagebox.showerror("数值", "超出 %d 字节范围" % size, parent=top)
                return
            data = pack_val(v, size, isf)
            top.destroy()
            self.write_block(addr, data,
                             on_done=lambda: self._value_written(addr, data, v, size))

        def cancel(ev=None):
            top.destroy()

        ttk.Button(btns, text="确定", width=8, command=ok).pack(side="left")
        ttk.Button(btns, text="取消", width=8, command=cancel).pack(side="left", padx=(8, 0))
        ent.bind("<Return>", ok)
        top.bind("<Escape>", cancel)

        size0 = TYPES[sizev.get()]
        raw = self._vals.get(addr)
        if raw and len(raw) >= size0:
            if sizev.get() in FLOAT_TYPES:
                var.set("%g" % unpack_val(raw, size0, True))
            else:
                v0 = unpack(raw, size0)
                var.set(hexs(v0, size0) if hexv.get() else str(v0))

        # 居中到主窗口上方并强制置顶，否则某些环境下会被主窗遮住
        top.update_idletasks()
        w, h = top.winfo_width(), top.winfo_height()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        rw, rh = self.root.winfo_width(), self.root.winfo_height()
        top.geometry("+%d+%d" % (rx + max(0, (rw - w) // 2), ry + max(0, (rh - h) // 3)))
        top.update_idletasks()
        top.lift()
        top.grab_set()
        top.focus_force()
        ent.focus_set()

    def unit_tool(self):
        """三组独立换算：十进制/十六进制、单浮点、双浮点。"""
        top = tk.Toplevel(self.root)
        top.title("进制换算")
        top.transient(self.root)
        top.resizable(False, False)
        f = ttk.Frame(top, padding=12)
        f.pack(fill="both", expand=True)

        rows = [(None, None),
                ("dec", "十进制"), ("hex", "十六进制"),
                (None, None),
                ("f32", "单浮点十进制"), ("f32h", "单浮点 HEX"),
                (None, None),
                ("f64", "双浮点十进制"), ("f64h", "双浮点 HEX")]
        init = {"dec": "0", "hex": "0", "f32": "0", "f32h": "00000000",
                "f64": "0", "f64h": "0000000000000000"}
        vs = {k: tk.StringVar(value=v) for k, v in init.items()}
        other = {"dec": "hex", "hex": "dec", "f32": "f32h", "f32h": "f32",
                 "f64": "f64h", "f64h": "f64"}
        lock = {"v": False}

        def convert(src):
            if lock["v"]:
                return
            lock["v"] = True
            try:
                dst = other[src]
                txt = vs[src].get().strip()
                if src in ("hex", "f32h", "f64h"):
                    txt = txt.replace("0x", "").replace("0X", "")
                    iv = int(txt or "0", 16)
                    if src == "hex":
                        vs[dst].set(str(iv & 0xFFFFFFFFFFFFFFFF))
                    elif src == "f32h":
                        vs[dst].set("%g" % struct.unpack(
                            "<f", struct.pack("<I", iv & 0xFFFFFFFF))[0])
                    else:
                        vs[dst].set("%g" % struct.unpack(
                            "<d", struct.pack("<Q", iv & 0xFFFFFFFFFFFFFFFF))[0])
                elif src == "dec":
                    iv = int(txt or "0", 10) & 0xFFFFFFFFFFFFFFFF
                    vs[dst].set("%X" % iv)
                elif src == "f32":
                    iv = struct.unpack("<I", struct.pack("<f", float(txt)))[0]
                    vs[dst].set("%08X" % iv)
                else:
                    iv = struct.unpack("<Q", struct.pack("<d", float(txt)))[0]
                    vs[dst].set("%016X" % iv)
            except (ValueError, struct.error, OverflowError, KeyError):
                pass
            finally:
                lock["v"] = False

        row = 0
        for k, label in rows:
            if k is None:
                row += 1
                continue
            ttk.Label(f, text=label, width=13).grid(row=row, column=0, sticky="w", pady=4)
            ttk.Entry(f, textvariable=vs[k], width=26).grid(row=row, column=1,
                                                            sticky="we", pady=4)
            vs[k].trace_add("write", lambda *a, k=k: convert(k))
            row += 1

        bar = ttk.Frame(f)
        bar.grid(row=row + 1, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(bar, text="关闭", width=6, command=top.destroy).pack(side="left")

        top.update_idletasks()
        w, h = top.winfo_width(), top.winfo_height()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        rw, rh = self.root.winfo_width(), self.root.winfo_height()
        top.geometry("+%d+%d" % (rx + max(0, (rw - w) // 2), ry + max(0, (rh - h) // 3)))
        top.update_idletasks()
        tw, th = top.winfo_width(), top.winfo_height()
        rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
        rw, rh = self.root.winfo_width(), self.root.winfo_height()
        top.geometry("+%d+%d" % (rx + max(0, (rw - tw) // 2),
                                  ry + max(0, (rh - th) // 2)))
        top.lift()          # 不加 grab_set，主窗口可以继续操作

    def _value_written(self, addr, data, v, size):
        disp = TYPES[self.vtype.get()]
        if len(data) == disp:
            self._vals[addr] = data
        else:                       # 写入长度和表格显示类型不一致，重读一次再显示
            try:
                self._vals[addr] = self.n.read(addr, disp, strict=True)[0]
            except NxError:
                self._vals[addr] = data
        self._refresh_rows(disp)
        self.status.config(text="已写入 0x%X = %s"
                              % (addr, ("%g" % v) if isinstance(v, float) else hexs(v, size)))

    def _redraw_rows(self):
        self._refresh_rows(TYPES[self.vtype.get()])

    def _row_vals(self, a, size):
        f = self._is_float()
        raw = self._vals.get(a)
        old = self._prev_vals.get(a)
        if raw and len(raw) >= size:
            cur = hexs_plain(unpack(raw, size), size) if self.res_hex.get() \
                else fmt_val(raw, size, f)
            bs = " ".join("%02X" % b for b in raw)
        else:
            cur = bs = "?"
        if old and len(old) >= size:
            o = hexs_plain(unpack(old, size), size) if self.res_hex.get() \
                else fmt_val(old, size, f)
        else:
            o = "-"
        return (addr_plain(a), o, cur, bs)

    def fetch_vals(self, size, addrs=None):
        """后台读取当前页候选的值（不再扫全量）。"""
        if addrs is None:
            addrs = self.page_rows()[0]
        addrs = list(addrs)
        if not addrs or not self.n:
            return
        self.stop = False        # 上一轮可能刚被取消，新任务不能继承那个标志

        def job():
            out = {}
            total = len(addrs)
            for i in range(0, total, 50):
                if self.stop:
                    break
                part = addrs[i:i + 50]

                def part_prog(d, t, i=i):
                    n = min(i + d, total)
                    self.q.put(("prog", 100.0 * n / total,
                                "正在读取候选值 %d / %d" % (n, total)))

                got = self.n.read_spans(part, size, progress=part_prog)
                for k, v in got.items():
                    if v:
                        out[k] = v
                self.q.put(("prog", 100.0 * min(i + 50, total) / total,
                            "正在读取候选值 %d / %d" % (min(i + 50, total), total)))
            return out

        def done(vals):
            for a, v in vals.items():
                self._prev_vals.setdefault(a, v)   # 首次读到的值先当基准，列里不会是空的
            self._vals.update(vals)
            self.show_hits(size, vals)
            self.q.put(("prog", 100.0, "本页 %d 条的值已更新" % len(vals)))

        self.run(job, done, None)

    def undo_search(self):
        if not self.hist:
            self.status.config(text="没有更早的结果了")
            return
        self.hits, self._prev_vals, self._vals = self.hist.pop()
        self.page_no = 0
        self.show_hits(TYPES[self.vtype.get()], self._vals)
        self.status.config(text="已退回上一次结果：%d 个" % len(self.hits))

    def refresh_vals(self):
        """只刷新当前页的数值，但对比基准取自全部已读过的值。"""
        if not (self.n and self.hits):
            self.status.config(text="没有候选可刷新")
            return
        rows = self.page_rows()[0]
        self._prev_vals = dict(self._vals)      # 全量快照，切页后也能看到上次值
        self.fetch_vals(TYPES[self.vtype.get()], rows)

    def do_next(self):
        if not self.n or not self.hits:
            self.status.config(text="没有候选")
            return
        size = TYPES[self.vtype.get()]
        fkind = self._is_float()
        cond = self.cond.get()
        value = None
        if cond not in CHANGE_CONDS:            # 变动类条件不需要输值
            try:
                value = self.value_of(self.value)
            except ValueError:
                messagebox.showerror("参数", "值格式不对")
                return
        self.res_hex.set(bool(self.is_hex.get()))
        old = list(self.hits)

        def job():
            keep = []
            read = {}
            n_old = len(old)
            for i0 in range(0, n_old, 256):
                if self.stop:
                    break
                part = old[i0:i0 + 256]

                def part_prog(d, t, i0=i0):
                    self.q.put(("prog", 100.0 * (i0 + d) / max(1, n_old),
                                "再次筛选 %d / %d　剩 %d" % (i0 + d, n_old, len(keep))))

                got = self.n.read_spans(part, size, progress=part_prog)
                for a in part:
                    raw = got.get(a)
                    if not raw:
                        continue
                    v = unpack_val(raw, size, fkind)
                    prev = None
                    _pv = self._vals.get(a)
                    if _pv and len(_pv) >= size:
                        prev = unpack_val(_pv, size, fkind)
                    if cond == C_SAME:
                        ok = prev is not None and v == prev
                    elif cond == C_DIFF:
                        ok = prev is not None and v != prev
                    elif cond == C_INC:
                        ok = prev is not None and v > prev
                    elif cond == C_DEC:
                        ok = prev is not None and v < prev
                    else:
                        ok = ((cond == C_EQ and v == value)
                              or (cond == C_NE and v != value)
                              or (cond == C_GT and v > value)
                              or (cond == C_GE and v >= value)
                              or (cond == C_LT and v < value)
                              or (cond == C_LE and v <= value))
                    if ok:
                        keep.append(a)
                        read[a] = raw
                self.q.put(("prog", 100.0 * min(i0 + 256, n_old) / max(1, n_old),
                            "再次筛选 %d / %d　剩 %d"
                            % (min(i0 + 256, n_old), n_old, len(keep))))
            return keep, read

        def done(r):
            self._scan_state(False)
            keep, read = r
            self.hist.append((list(self.hits), dict(self._prev_vals), dict(self._vals)))
            self._prev_vals = dict(self._vals)
            self._vals = read
            self.hits = keep
            self.show_hits(size, read)
            self.q.put(("prog", 100.0, "再次筛选：剩 %d 个" % len(keep)))

        def fail(msg):
            self._scan_state(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self.stop = False
        self.prog["value"] = 0
        self._scan_state(True)
        self.run(job, done, "再次筛选…", on_error=fail)

    def open_hit(self):
        sel = self.tree.selection()
        if not sel:
            return
        addr = int(self.tree.item(sel[0], "values")[0], 16)
        self.nb.select(self.t_mem)
        self.goto_addr(addr)

    # ---- 内存页
    def goto(self):
        text = self.addr.get().strip()
        if not text:
            return
        try:
            addr = int(text, 16)
        except ValueError:
            addr = None
        if addr is not None:
            self.goto_addr(addr)
            return
        if not self.n:
            messagebox.showinfo("地址", "先连接")
            return

        def done(a):
            self.goto_addr(a, keep_text=False,
                           note="%s → 0x%X" % (text, a))

        def fail(msg):
            messagebox.showerror("地址", msg + "\n\n支持：main / heap、十六进制偏移、"
                                          "[ ] 多级指针，例如\n[[main+041F8688]+4AD0]+867C8")

        self.run(lambda: self.eval_pointer(text), done, "解析 %s …" % text, on_error=fail)

    # ---- 顶部常驻指针计算器
    def calc_ptr(self):
        text = self.hdr_ptr.get().strip()
        if not text:
            self.status.config(text="指针表达式是空的")
            return
        if not self.n:
            self.status.config(text="先连接")
            return

        def done(a):
            self._ptr_result = a
            self.hdr_res.config(state="normal")
            self.hdr_res.delete(0, "end")
            self.hdr_res.insert(0, "%X" % a)
            self.hdr_res.config(state="readonly")
            self.status.config(text="%s → 0x%X" % (text, a))

        def fail(msg):
            self._ptr_result = None
            messagebox.showerror("指针", msg + "\n\n支持：main / heap、十六进制偏移、[ ] 多级指针")

        self.run(lambda: self.eval_pointer(text), done, "计算 %s …" % text, on_error=fail)

    def jump_ptr(self):
        if self._ptr_result is None:
            self.calc_ptr()
            return
        self.nb.select(self.t_mem)
        self.goto_addr(self._ptr_result, keep_text=False)

    def copy_ptr(self):
        if self._ptr_result is None:
            self.status.config(text="还没算出结果")
            return
        s = "0x%X" % self._ptr_result
        self.root.clipboard_clear()
        self.root.clipboard_append(s)
        self.status.config(text="已复制 %s" % s)

    def goto_ptr(self):
        text = self.ptr.get().strip()
        if not text:
            self.status.config(text="指针表达式是空的")
            return
        if not self.n:
            messagebox.showinfo("地址", "先连接")
            return

        def done(a):
            self.goto_addr(a, keep_text=False, note="%s → 0x%X" % (text, a))

        def fail(msg):
            messagebox.showerror("指针", msg + "\n\n支持：main / heap、十六进制偏移、"
                                          "[ ] 多级指针，例如\n[[main+041F8688]+4AD0]+867C8")

        self.run(lambda: self.eval_pointer(text), done, "解析 %s …" % text, on_error=fail)

    def eval_pointer(self, text):
        syms = {}
        if self.n:
            syms["main"] = getattr(self.n, "main_addr", 0) or 0
            syms["heap"] = getattr(self.n, "heap_addr", 0) or 0
        if not syms.get("main"):
            raise ValueError("还不知道 main 地址（先连接 / 点「枚举映射」）")

        def read64(a):
            d, err = self.n.read(a, 8)
            if err or len(d) < 8:
                raise ValueError("读 0x%X 失败%s"
                                 % (a, "：" + Nx.rc_text(err) if err else ""))
            return struct.unpack("<Q", d[:8])[0]

        return PtrExpr(text, read64, syms).parse()

    def _apply_flash(self):
        """变化的字节闪一下（绿），到时自动消失。"""
        now = time.time()
        self._flash = {a: t for a, t in self._flash.items() if t > now}
        self.hexbox.tag_remove("chg", "1.0", "end")
        if not self._page or not self._flash:
            return
        base, data = self._page
        for a in self._flash:
            off = a - base
            if 0 <= off < len(data):
                ln, k = off // 16 + 1, self._dcol(off)
                c0 = HEX_START + 3 * k
                self.hexbox.tag_add("chg", "%d.%d" % (ln, c0),
                                    "%d.%d" % (ln, c0 + 2))

    def flash_tick(self):
        try:
            if self._flash:
                self._apply_flash()
        finally:
            self.root.after(250, self.flash_tick)

    def render_page(self, addr, data, force=False, center=False):
        if not data:
            return
        if self._page == (addr, data) and not force:       # 一个字节都没变就不重绘，避免闪
            return
        same_base = bool(self._page and self._page[0] == addr)
        keep = self.hexbox.yview()[0] if same_base else 0.0
        self._buf_start = addr
        if same_base:
            old = self._page[1]
            now = time.time()
            for i in range(min(len(old), len(data))):
                if old[i] != data[i]:
                    self._flash[addr + i] = now + FLASH_SEC
        self._page = (addr, data)
        self.hexhead.config(text=hex_head(addr, self._big_endian()))
        self.hexbox.config(state="normal")
        self.hexbox.delete("1.0", "end")
        big = self._big_endian()
        for off in range(0, len(data), 16):
            ch = data[off:off + 16]
            if big:
                ch = ch[::-1]
            h = " ".join("%02X" % b for b in ch)
            a = "".join(chr(b) if 32 <= b < 127 else "." for b in ch)
            self.hexbox.insert("end", "%0*X  %-*s  |%s|\n"
                               % (ADDR_W, addr + off, HEX_WIDTH, h, a))
        self.hexbox.config(state="disabled")
        if center:
            self.hexbox.update_idletasks()
            if len(data) > 0x1000:          # 对齐到行，避免第一行被切一半
                self.hexbox.yview("%d.0" % (0x1000 // 16 + 1))
            else:
                self.hexbox.yview_moveto(0.0)
        else:
            self.hexbox.yview_moveto(keep)  # 自动刷新时保留滚动位置
        self._apply_sel()
        self._apply_edits()
        self._apply_flash()
        if self.sel:
            self._show_sel(self.sel)

    # ---- 自动刷新（对应 JNoExs 的 refreshCheckbox + Timer）
    def auto_tick(self):
        try:
            self._auto_once()
        finally:
            self.root.after(120, self.auto_tick)

    def _auto_once(self):
        """两个页面各自一个开关，互不干扰；只刷当前看得见的那一页。"""
        if not self.n:
            return
        tab = self.nb.select()
        if tab == str(self.t_mem):
            if self.m_auto.get():
                self._auto_mem(self._ms(self.m_auto_ms))
        elif tab == str(self.t_search):
            if self.auto.get():
                self._auto_results(self._ms(self.auto_ms))
        elif tab == str(self.t_watch):
            if self.w_auto.get():
                self._auto_watch(self._ms(self.w_auto_ms))

    @staticmethod
    def _ms(entry):
        try:
            return max(50, int(entry.get()))
        except (ValueError, tk.TclError):
            return 500

    def _auto_mem(self, ms):
        if self.refreshing or not self._mem_ready:
            return
        if time.time() - self._last_auto < ms / 1000.0:
            return
        self._last_auto = time.time()
        self.refreshing = True
        addr = self._buf_start

        def work():
            try:
                data = self.n.read(addr, 0x2000)[0]
            except Exception:                 # noqa: BLE001
                data = b""
            self.q.put(("page", addr, data))

        threading.Thread(target=work, daemon=True).start()

    def _auto_results(self, ms):
        """只刷新当前页那几十/几百条，和前一轮对比出「上次值」。"""
        if not self.hits:
            return
        if time.time() - self._last_auto_res < ms / 1000.0:
            return
        if time.time() - self._res_started < 3.0:     # 上一轮还没跑完就跳过
            return
        rows = list(self.page_rows()[0])
        if not rows:
            return
        self._last_auto_res = time.time()
        self._res_started = time.time()
        size = TYPES[self.vtype.get()]
        self._prev_vals = dict(self._vals)      # 全量快照，切页不丢上次值

        def job():
            out = {}
            got = self.n.read_spans(rows, size)
            for k, v in got.items():
                if v:
                    out[k] = v
            return out

        def done(vals):
            self._vals.update(vals)
            self._refresh_rows(size)

        self.run(job, done, None, on_error=lambda m: None)

    # ---- 暂停 / 继续
    def do_pause(self):
        if not self.n:
            return
        self.run(self.n.pause,
                 lambda rc: self.status.config(text="已暂停" if not rc else "暂停失败"),
                 "暂停…")

    def do_resume(self):
        if not self.n:
            return
        self.run(self.n.resume,
                 lambda rc: self.status.config(text="已继续" if not rc else "继续失败"),
                 "继续…")

    def goto_addr(self, addr, keep_text=False, note=None, keep_sel=None):
        if not self.n:
            return
        self.cur = addr
        self._anchor = self._cur = None
        self._edits = {}
        self._flash = {}
        self._edit_buf = ""
        self._edit_addr = None
        start = max(0, addr - 0x1000)

        def done(data):
            if not data:
                fail("读不到 0x%X（可以试试相邻地址）" % addr)
                return
            if not keep_text:            # 表达式就留着，下次回车可以重新解析
                self.addr.delete(0, "end")
                self.addr.insert(0, addr_plain(addr))
            self._mem_ready = True
            for b in self.nav_btns:
                b.config(state="normal")
            self._page = None
            self.render_page(start, data, center=True)
            if keep_sel:
                self._restore_sel(keep_sel)
            if note:
                self.status.config(text=note)

        def fail(msg):
            self.hexbox.config(state="normal")
            self.hexbox.delete("1.0", "end")
            self.hexbox.insert("end", "× 读 0x%X 失败\n%s\n" % (addr, msg))
            self.hexbox.config(state="disabled")

        def job():
            data, err = self.n.read(start, 0x2000)
            return data

        self.run(job, done, "读 0x%X …" % addr, on_error=fail)

    def _restore_sel(self, rng):
        """把“地址范围”的选中恢复到新的缓冲上（滚动重载后用）。"""
        lo, hi = rng
        base = self._buf_start
        data = self._page[1] if self._page else b""

        def disp(a):
            off = a - base
            if 0 <= off < len(data):
                return (off // 16 + 1, self._dcol(off))
            return None

        a1, a2 = disp(lo), disp(hi)
        if a1 and a2:
            self._anchor, self._cur = a1, a2
            self._apply_sel()
            self._show_sel()

    def _mem_reset(self):
        """刚打开/刚断开：右侧显示全 0，翻页和选择都禁用，等用户主动跳转。"""
        self._mem_ready = False
        for b in self.nav_btns:
            b.config(state="disabled")
        self.cur = 0
        self._page = None
        self._anchor = self._cur = None
        self.sel = None
        self._clear_sel_box()
        self._edits = {}
        self._flash = {}
        self.render_page(0, bytes(0x1000))
        self.addr.delete(0, "end")
        self.addr.insert(0, addr_plain(0))

    def mem_move(self, delta):
        """把内存视图整体上下挪 delta 字节（负=往低地址）。
        每次挪动就重新读一页，所以能无限往上/往下翻，不受“只加载一页”限制。"""
        if not self.n or not self._mem_ready:
            return
        self.goto_addr(max(0, self.cur + delta), keep_text=False)

    def mem_view(self):
        """独立的查看窗口：和主内存页一样上下滚动（默认不自动刷新）。"""
        old = getattr(self, "_mv", None)
        if old is not None and old.winfo_exists():
            old.lift()
            return
        win = tk.Toplevel(self.root)
        self._mv = win
        win.title("内存查看")
        mv = self.conf.get("memview")
        h = 700
        if isinstance(mv, dict):
            try:
                h = int(str(mv.get("size", "")).split("x")[1])
            except (ValueError, IndexError):
                h = 700
        self.conf["memview"] = {"size": "670x%d" % h}
        save = self._dialog(win, "memview", "670x%d" % h)
        win.resizable(False, True)        # 宽度锁死，只能拉高
        win.lift()
        st = {"addr": self.cur or 0, "top": self.cur or 0, "busy": False, "data": b"",
              "sel_a": None, "sel_b": None, "edited": set()}

        def close():
            save()
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", close)

        def big():
            return self._big_endian()

        bar = ttk.Frame(win, padding=(8, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text="地址").pack(side="left")
        ent = ttk.Entry(bar, width=14)
        ent.insert(0, addr_plain(st["top"]))
        ent.pack(side="left", padx=4)

        def parse(txt):
            try:
                return int(txt.strip().replace("0x", "").replace("0X", ""), 16)
            except ValueError:
                return st["top"]

        def go(delta=0, absolute=None):
            st["top"] = max(0, absolute if absolute is not None else st["top"] + delta)
            ent.delete(0, "end")
            ent.insert(0, addr_plain(st["top"]))
            draw(center=True)

        ent.bind("<Return>", lambda e: go(absolute=parse(ent.get())))
        ttk.Button(bar, text="跳转", width=5,
                   command=lambda: go(absolute=parse(ent.get()))).pack(side="left")
        ttk.Button(bar, text="上一页", width=7,
                   command=lambda: go(-0x1000)).pack(side="left", padx=(10, 0))
        ttk.Button(bar, text="上一行", width=7,
                   command=lambda: go(-16)).pack(side="left", padx=4)
        ttk.Button(bar, text="下一行", width=7,
                   command=lambda: go(16)).pack(side="left")
        ttk.Button(bar, text="下一页", width=7,
                   command=lambda: go(0x1000)).pack(side="left", padx=4)
        auto = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="自动刷新", variable=auto).pack(side="left", padx=(12, 0))
        ttk.Checkbutton(bar, text="切换端序", variable=self.m_big,
                        command=self._on_endian).pack(side="left", padx=(10, 0))

        infobar = ttk.Frame(win)
        infobar.pack(fill="x")
        sel_lbl = ttk.Label(infobar, text="选中：-", anchor="w", padding=(10, 0, 10, 4))
        sel_lbl.pack(side="left")
        head = tk.Label(win, text=hex_head(st["addr"], big()), font=("Consolas", 11, "bold"),
                        anchor="w", bg="#1b1f27", fg="#8fa6c0", padx=8, pady=3)
        head.pack(fill="x")
        wrap = ttk.Frame(win)
        wrap.pack(fill="both", expand=True)
        body = tk.Text(wrap, font=("Consolas", 11), wrap="none", bg="#0f1115",
                       fg="#d7dae0", padx=6, pady=6, borderwidth=0,
                       highlightthickness=0)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=body.yview)
        body.configure(yscrollcommand=sb.set)
        body.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        body.tag_configure("hl", background=SEL_BG, foreground="#ffffff")
        body.tag_configure("edit", background="#7a4a00", foreground="#ffd479")

        def render(data, center=False):
            addr = st["addr"]
            st["data"] = data
            keep = None
            if not center:
                try:
                    keep = body.index("@0,0")
                except tk.TclError:
                    keep = None
            head.config(text=hex_head(addr, big()))
            body.config(state="normal")
            body.delete("1.0", "end")
            rev = big()
            for off in range(0, len(data), 16):
                ch = data[off:off + 16]
                if rev:
                    ch = ch[::-1]
                hs = " ".join("%02X" % b for b in ch)
                asc = "".join(chr(b) if 32 <= b < 127 else "." for b in ch)
                body.insert("end", "%010X  %-47s  |%s|\n" % (addr + off, hs, asc))
            for a in st["edited"]:
                o2 = a - addr
                if 0 <= o2 < len(data):
                    ln, k = o2 // 16 + 1, o2 % 16
                    if rev:
                        k = 15 - k
                    body.tag_add("edit", "%d.%d" % (ln, HEX_START + 3 * k),
                                 "%d.%d" % (ln, HEX_START + 3 * k + 2))
            body.config(state="disabled")
            if center:
                body.update_idletasks()
                if len(data) > 0x1000:
                    body.yview("%d.0" % (0x1000 // 16 + 1))
                else:
                    body.yview_moveto(0.0)
            elif keep:
                body.yview(keep)            # 刷新时保持滚动位置
            draw_sel()

        def draw(center=False):
            if st["busy"] or not self.n:
                return
            st["busy"] = True
            addr = max(0, st["top"] - 0x1000)
            st["addr"] = addr

            def job():
                data, err = self.n.read(addr, 0x2000)
                return data

            def done(data):
                st["busy"] = False
                if not win.winfo_exists():
                    return
                if data:
                    render(data, center)
                else:
                    sel_lbl.config(text="0x%X 读不到" % addr)

            self.run(job, done, None)

        def top_addr():
            try:
                line = int(body.index("@0,0").split(".")[0])
            except tk.TclError:
                return st["top"]
            return st["addr"] + (line - 1) * 16

        def recenter():
            """到顶/到底了：以当前顶部地址为中心重新载一页，滚轴回到中间。"""
            st["top"] = top_addr()
            ent.delete(0, "end")
            ent.insert(0, addr_plain(st["top"]))
            draw(center=True)

        def on_wheel(ev):
            body.yview_scroll(-3 if ev.delta > 0 else 3, "units")
            f = body.yview()
            if ev.delta > 0 and f[0] <= 0.0:
                recenter()
            elif ev.delta < 0 and f[1] >= 1.0:
                recenter()
            return "break"

        body.bind("<MouseWheel>", on_wheel)
        body.bind("<Shift-MouseWheel>", on_wheel)

        def on_sb_release(ev=None):
            f = body.yview()
            if f[0] <= 0.0 or f[1] >= 1.0:
                recenter()

        sb.bind("<ButtonRelease-1>", on_sb_release)

        def idx(ev):
            line, col = body.index("@%d,%d" % (ev.x, ev.y)).split(".")
            return int(line), max(0, min(15, (int(col) - HEX_START) // 3))

        def addr_of(line, k):
            kk = 15 - k if big() else k
            return max(st["addr"], st["addr"] + (line - 1) * 16 + kk)

        def sel_range():
            if st["sel_a"] is None:
                return None
            return min(st["sel_a"], st["sel_b"]), max(st["sel_a"], st["sel_b"])

        def draw_sel(move_entry=False):
            body.tag_remove("hl", "1.0", "end")
            rng = sel_range()
            if not rng:
                sel_lbl.config(text="选中：-")
                return
            lo, hi = rng
            base = st["addr"]
            data = st.get("data") or b""
            for off in range(lo - base, min(hi - base, len(data) - 1) + 1):
                if off < 0:
                    continue
                ln, k = off // 16 + 1, off % 16
                if big():
                    k = 15 - k
                body.tag_add("hl", "%d.%d" % (ln, HEX_START + 3 * k),
                             "%d.%d" % (ln, HEX_START + 3 * k + 2))
            txt = "选中 0x%X - 0x%X（%d 字节）" % (lo, hi, hi - lo + 1)
            vals = [data[a - base] for a in range(lo, min(hi, base + len(data) - 1) + 1)
                    if 0 <= a - base < len(data)]
            if vals:
                txt += "  = " + " ".join("%02X" % v for v in vals[:16])
                if len(vals) > 16:
                    txt += " …（共 %d 字节）" % len(vals)
            sel_lbl.config(text=txt)
            if move_entry:               # 地址栏跟到选中起点，方便直接点「跳转」
                ent.delete(0, "end")
                ent.insert(0, addr_plain(lo))

        def on_press(ev):
            try:
                win.focus_force()
                body.focus_set()
            except tk.TclError:
                pass
            a = addr_of(*idx(ev))
            st["sel_a"] = st["sel_b"] = a
            draw_sel(move_entry=True)
            return "break"

        def on_drag(ev):
            if st["sel_a"] is None:
                return "break"
            st["sel_b"] = addr_of(*idx(ev))
            draw_sel(move_entry=True)
            return "break"

        body.bind("<Button-1>", on_press)
        body.bind("<B1-Motion>", on_drag)

        def sel_text():
            rng = sel_range()
            if not rng:
                return ""
            lo, hi = rng
            base = st["addr"]
            data = st.get("data") or b""
            out = []
            for off in range(0, len(data), 16):
                for k in range(16):
                    a = base + off + (15 - k if big() else k)
                    if lo <= a <= hi:
                        out.append("%02X" % data[off + (15 - k if big() else k)])
            return " ".join(out)

        def copy_hex():
            txt = sel_text()
            if not txt:
                self.status.config(text="先在弹窗里拖选一段 HEX")
                return
            self.root.clipboard_clear()
            self.root.clipboard_append(txt)
            self.status.config(text="已复制 HEX：%s%s"
                                    % (txt[:48], "…" if len(txt) > 48 else ""))

        def copy_addr():
            a = st["sel_a"] if st["sel_a"] is not None else st["addr"]
            self.root.clipboard_clear()
            self.root.clipboard_append(addr_plain(a))
            self.status.config(text="已复制地址 %s" % addr_plain(a))

        def cur_addr():
            return st["sel_a"] if st["sel_a"] is not None else st["addr"]

        def menu_watch():
            self.watch_add_addr(cur_addr(), self.wtype.get())

        def menu_cheat():
            a = cur_addr()
            size = TYPES.get(self.wtype.get(), 4)
            base = st["addr"]
            data = st.get("data") or b""
            off = a - base
            raw = data[off:off + size] if 0 <= off <= len(data) - size else None
            self._cheat_from_addr(a, size, raw)

        menu = tk.Menu(win, tearoff=0)
        menu.add_command(label="复制地址", command=copy_addr)
        menu.add_command(label="添加到监视列表", command=menu_watch)
        menu.add_command(label="制作金手指…", command=menu_cheat)
        menu.add_separator()
        menu.add_command(label="寻找指针",
                         command=lambda: self._mv_goto_ptr(
                             win, st["sel_a"] if st["sel_a"] is not None else st["addr"]))

        def popup(ev):
            if st["sel_a"] is None:
                on_press(ev)
            menu.tk_popup(ev.x_root, ev.y_root)

        body.bind("<Button-3>", popup)
        body.bind("<Control-c>", lambda e: (copy_hex(), "break")[1])
        body.bind("<Control-C>", lambda e: (copy_hex(), "break")[1])
        win.bind("<Control-c>", lambda e: (copy_hex(), "break")[1])
        win.bind("<Control-C>", lambda e: (copy_hex(), "break")[1])

        edit = {"buf": "", "addr": None}

        def on_key(ev):
            """直接敲十六进制改字节（和主内存页一致，敲满 2 位就写）。"""
            if ev.state & 0x4:            # Ctrl/Alt 留给快捷键
                return None
            ch = ev.char.upper()
            if ch not in "0123456789ABCDEF":
                return "break"
            if st["sel_a"] is None:
                return "break"
            tgt = st["sel_a"]
            if edit["addr"] != tgt:
                edit["addr"] = tgt
                edit["buf"] = ""
            edit["buf"] += ch
            if len(edit["buf"]) >= 2:
                val = int(edit["buf"][:2], 16)
                edit["buf"] = ""
                st["sel_a"] = st["sel_b"] = tgt + 1
                edit["addr"] = st["sel_a"]
                self._mv_poke(win, st, render, tgt, val)
            return "break"

        body.bind("<Key>", on_key)

        def tick():
            if not win.winfo_exists():
                return
            if auto.get():
                draw()
            win.after(700, tick)

        draw(center=True)
        win.after(700, tick)
        def apply_patch(addr, data):
            """主页面改了字节，同步到弹窗（同一页才看得见）。"""
            if not win.winfo_exists():
                return
            buf = bytearray(st.get("data") or b"")
            off = addr - st["addr"]
            for i, v in enumerate(data):
                if 0 <= off + i < len(buf):
                    buf[off + i] = v
                    st["edited"].add(addr + i)
            st["data"] = bytes(buf)
            render(st["data"])

        self._mv_apply = apply_patch
        self._mv_draw = draw
        win.bind("<Destroy>",
                 lambda e: (setattr(self, "_mv_draw", None),
                            setattr(self, "_mv_apply", None))
                 if e.widget is win else None)

    def _mv_poke(self, win, st, render, addr, val):
        """弹窗里直接敲十六进制写一个字节。"""
        def job():
            if not self.n:
                return False
            self.n.write(addr, bytes((val,)))
            return True

        def done(ok):
            if not ok or not win.winfo_exists():
                return
            data = bytearray(st.get("data") or b"")
            off = addr - st["addr"]
            if 0 <= off < len(data):
                data[off] = val
                st["data"] = bytes(data)
                st["edited"].add(addr)
                render(st["data"])
                self._edits[addr] = val
                self._patch_block(addr, bytes((val,)))    # 同步给主页面
                self.status.config(text="弹窗写入 0x%X = %02X" % (addr, val))

        self.run(job, done, None)

    def _mv_goto_ptr(self, win, addr):
        win.destroy()
        self.ptr_focus(addr)

    def on_wheel(self, ev):
        if not self._mem_ready:
            return "break"
        self._scroll_units(-3 if ev.delta > 0 else 3, ev.delta > 0)
        return "break"

    def on_wheel_page(self, ev):
        if not self._mem_ready:
            return "break"
        self._scroll_units(-20 if ev.delta > 0 else 20, ev.delta > 0)
        return "break"

    def _scroll_units(self, units, up):
        """缓冲区内自由滚动；到顶/到底再往上/下就重载一段，滚轴回到中间。"""
        self.hexbox.yview_scroll(units, "units")
        f = self.hexbox.yview()
        if up and f[0] <= 0.0:
            self._recenter_view()
        elif (not up) and f[1] >= 1.0:
            self._recenter_view()

    def _recenter_view(self):
        try:
            line = int(self.hexbox.index("@0,0").split(".")[0])
        except tk.TclError:
            return
        top = self._buf_start + (line - 1) * 16
        self.goto_addr(top, keep_text=False, keep_sel=self._sel_range())

    def _sb_release(self):
        f = self.hexbox.yview()
        if f[0] <= 0.0 or f[1] >= 1.0:
            self._recenter_view()

    def page(self, d):
        self.mem_move(d * 0x1000)

    def _sel_range(self):
        """当前页选中的地址范围（地址小的在前）。"""
        if self._anchor and self._cur:
            (l1, k1), (l2, k2) = sorted([self._anchor, self._cur])
            base = self._buf_start
            big = self._big_endian()
            a1 = base + (l1 - 1) * 16 + (15 - k1 if big else k1)
            a2 = base + (l2 - 1) * 16 + (15 - k2 if big else k2)
            return min(a1, a2), max(a1, a2)
        if self.sel:
            return self.sel, self.sel
        return None

    def _toggle_selinfo(self):
        """开/关「选中内容」：关掉后停止更新，但保留已经显示的内容。"""
        if self.selinfo_on.get():
            self._fill_sel_box(self._sel_range(), True)
            self.status.config(text="选中内容已启用")
        else:
            job = getattr(self, "_sel_job", None)
            if job:
                try:
                    self.root.after_cancel(job)
                except tk.TclError:
                    pass
                self._sel_job = None
            self.status.config(text="选中内容已关闭（保留当前内容）")

    def _clear_sel_box(self):
        """真正清空选中内容框（断开/重置时用，不受开关影响）。"""
        box = getattr(self, "selinfo", None)
        if box is None:
            return
        try:
            if not box.winfo_exists():
                return
            box.config(state="normal")
            box.delete("1.0", "end")
            box.config(state="disabled")
        except tk.TclError:
            pass

    def _fill_sel_box(self, rng, immediate=False):
        """左栏「选中内容」：字节、ASCII、常见宽度的数值；关掉开关就完全不处理。"""
        box = getattr(self, "selinfo", None)
        if box is None:
            return
        try:
            if not box.winfo_exists():      # 窗口已经关了，防抖回调晚到时直接退出
                return
        except tk.TclError:
            return
        on = getattr(self, "selinfo_on", None)
        if on is None or not on.get():      # 没启用：停掉任务，但不清空已有内容
            job = getattr(self, "_sel_job", None)
            if job:
                try:
                    self.root.after_cancel(job)
                except tk.TclError:
                    pass
                self._sel_job = None
            return
        if rng is not None and not immediate:
            job = getattr(self, "_sel_job", None)      # 拖选时抖动：停顿 50ms 再重建
            if job:
                try:
                    self.root.after_cancel(job)
                except tk.TclError:
                    pass
            self._sel_job = self.root.after(50, lambda: self._fill_sel_box(rng, True))
            return
        self._sel_job = None
        box.config(state="normal")
        box.delete("1.0", "end")
        page = self._page
        if not rng or not page:          # 没选中就什么都不显示
            box.config(state="disabled")
            return
        lo, hi = rng
        base, data = page
        a = max(lo, base)
        b = min(hi, base + len(data) - 1)
        if b < a:
            box.insert("end", "选区不在当前页")
            box.config(state="disabled")
            return
        raw = data[a - base:b - base + 1]
        box.insert("end", "0x%X - 0x%X（%d 字节）\n" % (lo, hi, hi - lo + 1))
        box.insert("end", "HEX   " + " ".join("%02X" % v for v in raw) + "\n")
        box.insert("end", "ASCII " + "".join(chr(v) if 32 <= v < 127 else "." for v in raw) + "\n")
        for size, name in ((1, "u8"), (2, "u16"), (4, "u32"), (8, "u64")):
            vals = [int.from_bytes(raw[off:off + size], "little")
                    for off in range(0, len(raw) - size + 1, size)]
            if not vals:
                continue
            box.insert("end", "%-4s   %s\n" % (name, " ".join("0x%X" % v for v in vals)))
        box.config(state="disabled")

    def _copy_selinfo(self):
        box = getattr(self, "selinfo", None)
        if box is None:
            return
        text = box.get("1.0", "end").strip()
        if not text:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.config(text="已复制选中内容（%d 行）" % len(text.splitlines()))

    def _show_sel(self, addr=None):
        """内存页顶部那一行“选中 0x… = XX（N 字节）”。"""
        rng = self._sel_range()
        if not rng:
            self.mem_sel.config(text="选中：-")
            self._fill_sel_box(None)
            return
        lo, hi = rng
        n = hi - lo + 1
        txt = "选中 0x%X" % lo
        if hi > lo:
            txt += " - 0x%X" % hi
        if n == 1 and self._page:
            base, data = self._page
            off = lo - base
            if 0 <= off < len(data):
                txt += " = %02X" % data[off]
        txt += "（%d 字节）" % n
        self.mem_sel.config(text=txt)
        self._fill_sel_box(rng)

    def pick(self, ev):
        line, col = self._idx(ev)
        k = self._byte_of(col)
        off_k = 15 - k if self._big_endian() else k
        self.sel = self._buf_start + (line - 1) * 16 + off_k
        self.addr.delete(0, "end")
        self.addr.insert(0, addr_plain(self.sel))
        self.status.config(text="选中 0x%X（第 %d 行 第 %d 列）"
                              % (self.sel, line, k + 1))
        self._show_sel(self.sel)
        self._fill_write_value(self.sel)

    def _wval_len(self):
        return TYPES.get(self.wtype.get(), 4) * 2      # 字节数 → 十六进制位数

    def _is_float(self):
        return self.vtype.get() in FLOAT_TYPES

    def _search_len(self):
        if self._is_float():
            return 32
        return (TYPES.get(self.vtype.get(), 4) * 2) if self.is_hex.get() else 24

    def _sync_hex_enabled(self):
        try:
            off = self._is_float() or self.cond.get() in CHANGE_CONDS
            self.hex_chk.config(state="disabled" if off else "normal")
        except tk.TclError:
            pass

    def _repad(self):
        for v in (self.sval, self.sval2):
            v.set(v.get())          # 重新跑一遍 trim，切 HEX/十进制时清掉不合法字符
        if not self.sval.get():
            self.sval.set(self._default_value())
        self._spad()
        self._spad2()
        self._sync_hex_enabled()

    def _default_value(self):
        if self._is_float():
            return "0"
        size = TYPES.get(self.vtype.get(), 4)
        return "0" * (size * 2) if self.is_hex.get() else "0"

    def _on_type_change(self):
        """换类型直接重置值框：整数/浮点格式互不兼容，硬转会得到垃圾。"""
        self.sval.set(self._default_value())
        self.sval2.set("")
        self._repad()

    def _on_hex_toggle(self):
        """勾/取消 HEX 时把框里的值换算成另一种进制重新显示。"""
        if self._is_float():
            return
        size = TYPES.get(self.vtype.get(), 4)
        txt = self.sval.get().strip()
        try:
            v = int(txt, 10 if self.is_hex.get() else 16)
        except ValueError:
            v = 0
        if v >= (1 << (8 * size)):
            v = 0
        self.sval.set(hexs(v, size) if self.is_hex.get() else str(v))
        self._repad()

    def _hexvar(self, var, lenfn, hexfn, pad_empty=True, floatfn=lambda: False):
        """给输入框挂上「只留十六进制 / 超长截到末几位 / 不够左侧补 0」；返回补零函数。"""
        lock = {"v": False}

        def trim(*a):
            if lock["v"]:
                return
            cur = var.get()
            if floatfn():                       # 浮点模式：允许数字、小数点、正负号、e
                s = "".join(c for c in cur if c in "0123456789.-+eE")
            elif hexfn():
                s = "".join(c for c in cur if c in "0123456789abcdefABCDEF").upper()
            else:
                s = "".join(c for c in cur if c.isdigit())
            n = lenfn()
            if len(s) > n:
                s = s[-n:]
            if s != cur:
                lock["v"] = True
                var.set(s)
                lock["v"] = False

        def pad(ev=None):
            if floatfn() or not hexfn():
                return None
            cur = var.get()
            if not cur and not pad_empty:
                return None
            n = lenfn()
            s = (cur[-n:].rjust(n, "0") if cur else "0" * n)
            lock["v"] = True
            var.set(s)
            lock["v"] = False
            return None

        var.trace_add("write", trim)
        return pad

    def poke(self):
        if not self.n:
            return
        if self.sel is None:
            messagebox.showinfo("写入", "先在内存里点一行选地址")
            return
        size = TYPES[self.wtype.get()]
        try:
            v = int(self.wvalue.get().strip() or "0", 16)
            data = pack_e(v, size, False)        # 写入永远小端（Switch 本体）
        except ValueError:
            messagebox.showerror("值", "值格式不对")
            return
        addr = self.sel

        def job():
            old = self.n.read(addr, size, strict=True)[0]
            self.n.write(addr, data)
            return old, self.n.read(addr, size, strict=True)[0]

        def done(r):
            old, back = r
            self.status.config(text="0x%X：%d → %d  %s"
                                    % (addr, unpack(old, size), unpack(back, size),
                                       "✓" if back == data else "× 不一致"))
            self.goto_addr(self.cur)

        self.run(job, done, "写入 0x%X…" % addr)


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:                        # noqa: BLE001
        import traceback
        try:
            messagebox.showerror("启动失败", "%s\n\n%s" % (e, traceback.format_exc()))
        except Exception:                         # noqa: BLE001
            pass
