#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NxSearch.pyw —— Switch 内存搜索 / 指针回溯 / 金手指生成（单文件）

一、后端（两种，接口同名，上层不区分）
    实机   Nx       Noexes，TCP 7331
    模拟器 FastNx   GDB Stub 6543 控制面 + ReadProcessMemory 直读宿主镜像
           GdbNx    兜底：全程走 GDB（慢，但任何 yuzu 系模拟器都能用）
    连接顺序：FastNx → GdbNx。
    接口：prepare / read / write / read_spans / all_regions / dump_ptr
          / main_addr / heap_addr / tid / build_id

二、页面
    搜索数值 · 内存查看 · 监视列表 · 指针扫描 · 读写追踪 · 代码调试 · 金手指 · 关于

三、搜索怎么做的
    1. 范围 → 与真实可读段求交，切成「段内」小块，读的时候永不跨段
       （实机跨段整次 READ 会失败，之后只能 4 KB 一块地试，很慢）
    2. 块内比较：1 字节 translate、2 字节拆高低字节、4/8 字节拆字节平面，
       都是 C 级运算，界面线程不会被逐槽 Python 拖住
    3. 开扫前抽 8 MB 估命中量：确定上千万条就直接存位图（BitHits，1 bit/槽），
       地址按「段起点 + 序号 × 步长」现算，一个地址都不存
    4. 再次搜索：稀疏结果按地址合并窗口读；稠密结果整段重读 + 整块比较，
       读和算两条线程重叠，整块无命中的段直接跳过
    5. 内存保护：开扫前按可用内存预估，中途超限就报错，不让程序被撑爆
    结果存储：位图（稠密，槽数 ÷ 8 字节）或地址数组 + 基准值（稀疏，12 字节/条）

四、其它功能
    未知初始值：仅模拟器；SnapScan 存整个范围的值，再筛时整块比较
    指针：dump_ptr 流式建反向索引 → BFS 追链 → 按当前内存验落地
    金手指：链 → Atmosphere 代码（58/78/6x 型），可导出，也能临时写进内存试；
            金手指页带逐行解读（含机器码反汇编、走链算地址、按键条件）
    监视：表达式 / 地址，可锁定（定时重写）、备注，导入导出带备注
    追踪：观察点（模拟器）记录谁读写了这个地址

五、Noexes 协议要点（来自 JNoExsClient v1.1.3 的字节码）
    READ(6): 地址 long + 长度 int
             → Result(attached)
             → 循环[Result + flag(u8) + len(u32) + (flag ? pos(u32)+RLE : 原始)]
             → 收尾 Result
    QUERY_MULTI(13): 地址 + 条数 → 每条 28 字节(addr,size,type,perm,Result)
                     → 收尾 Result
    main/heap: cs=[CODE_STATIC(3) 且 perm==5]；len==1 → main=cs[0]；
               否则 rtld=cs[0]、main=cs[1]

六、为什么是单文件
    以前拆成 noexes_link / noexes_dump 两个模块，被清理掉之后就打不开了。

依赖：capstone（反汇编）、keystone（汇编）可选；没装只是钩子相关功能不可用。
"""

import bisect
import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import re
import socket
import struct
import sys
import threading
import time
from array import array
import tkinter as tk
import webbrowser
from tkinter import ttk, messagebox
from tkinter import filedialog as _fd

filedialog = _fd          # App.__init__ 里会用 _MsgBox 包一层（弹窗居中到主窗口）

try:                                       # 反汇编/汇编：没装也能用，只是钩子做不了
    import capstone
except ImportError:                        # pragma: no cover
    capstone = None

try:
    import keystone
except ImportError:                        # pragma: no cover
    keystone = None

_CS = None


def disasm_one(raw, addr=0):
    """把 4 字节指令变成 "str w0, [x1, #0x10]"；没装 capstone 就返回十六进制。"""
    global _CS
    if not raw:
        return "?"
    if capstone is None or len(raw) < 4:
        return raw[:4].hex().upper()
    if _CS is None:
        _CS = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for ins in _CS.disasm(bytes(raw[:4]), addr):
        return "%s %s" % (ins.mnemonic, ins.op_str)
    return raw[:4].hex().upper()

APP_NAME = "Switch RAM Search (Noexes / Emu)"
APP_VER = "1.4.0"
CHEAT_HOLD_MS = 300     # 勾选后每隔这么久重写一次（锁值）
WATCH_HOLD_MS = 300     # 监视列表锁定行：每隔这么久重写一次（不依赖「自动刷新」）
try:
    sys.setswitchinterval(0.001)   # GIL 每 1 ms 轮转一次，搜索时界面才不卡死
except (AttributeError, ValueError):
    pass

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
READ_CHUNK = 0x2000000     # 实机一次要 32 MB（服务端 8 KB 流式回；实测 32 MB 已接近上限）
# 指针扫描默认参数（对齐 Breeze：search_range / last_range / num_offsets / depth）
# 对齐 Breeze 的 ptrscan：depth / maxoff / maxnodes（默认 4 / 0x800 / 40000）
# 它没有「每节点候选数」，也没有「末跳单独限制」——hexmaxoff 对每一跳都一样
PTR_DEPTH, PTR_RANGE = 4, 0x800
PTR_MAXNODE = 40000
EMU_OFFSETNUM = True          # 模拟器也用 Offset Num（候选）截断；改 False 就回到 Breeze 的「只按每层节点上限」
PTR_NUM = 1                   # 「候选(Offset Num)」输入框的默认值
PTR_BUDGET, PTR_CHAINS = 120, 50
TAB_PINK = "#FF346F"            # 选中页签 / 列表选中的主色（统一色系）
MEM_WIN_W = 710                  # 弹窗内存查看的宽度（工具条一行放得下）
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
C_UNKNOWN = "未知初始值"
CONDS = [C_EQ, C_NE, C_GT, C_GE, C_LT, C_LE, C_BTW, C_UNKNOWN,
         C_SAME, C_DIFF, C_INC, C_DEC]
CHANGE_CONDS = (C_SAME, C_DIFF, C_INC, C_DEC)


def _cond_ok(cond, v, prev, value):
    """筛选条件判断（未知初始值的快照模式用）。"""
    if cond == C_SAME:
        return prev is not None and v == prev
    if cond == C_DIFF:
        return prev is not None and v != prev
    if cond == C_INC:
        return prev is not None and v > prev
    if cond == C_DEC:
        return prev is not None and v < prev
    if cond == C_EQ:
        return v == value
    if cond == C_NE:
        return v != value
    if cond == C_GT:
        return v > value
    if cond == C_GE:
        return v >= value
    if cond == C_LT:
        return v < value
    if cond == C_LE:
        return v <= value
    return False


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


# build-id note 的固定头（namesz=4、descsz=0x14、type=3、name="GNU\\0"）
BID_PAT = b"\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00"


def scan_build_id(read, start, end, chunk, stop=None, retry_partial=False):
    """在 [start, end) 里找 GNU build-id note，返回 40 位十六进制；找不到返回 ""。

    note 头后面紧跟 20 字节就是 build id —— 和 Atmosphere 拼 cheats/<bid>.txt 用的是同一个值。
    retry_partial=True：读失败时把「失败点之前读到的有效字节」接着往下扫（实机 READ 的语义），
    否则直接跳到下一块。
    """
    keep = len(BID_PAT) + 20 - 1
    addr, tail = start, b""
    while addr < end:
        if stop and stop():
            return ""
        n = min(chunk, end - addr)
        data, err = read(addr, n)
        data = data or b""
        buf = tail + data
        i = buf.find(BID_PAT)
        while i >= 0:
            if i + len(BID_PAT) + 20 <= len(buf):
                bid = buf[i + len(BID_PAT):i + len(BID_PAT) + 20]
                if any(bid):
                    return bid.hex().upper()
            i = buf.find(BID_PAT, i + 1)
        if retry_partial and err:          # 读失败：出错前读到的那段已经扫过，接着往下走
            addr += len(data) if data else n
            tail = b""
            continue
        tail = buf[-keep:]
        addr += n
    return ""


class ThinScroll(tk.Canvas):
    """自绘细滚动条：没有箭头，只有一条圆角滑块（竖向/横向都行）。"""

    TROUGH = "#FDE9F0"          # 浅粉槽，跟页签同一色系
    THUMB = "#FF9CB6"           # 常态滑块：淡粉
    THUMB_HOVER = "#FF346F"     # 悬停：页签主色

    def __init__(self, parent, orient="vertical", command=None, thickness=10,
                 **kw):
        self.orient = orient
        self._cmd = command
        self.first, self.last = 0.0, 1.0
        self._drag = None
        self._hover = False
        try:                          # 槽色跟页面底色一致
            self.TROUGH = (ttk.Style(parent).lookup("TFrame", "background")
                           or "#f0f0f0")
        except tk.TclError:
            pass
        if orient == "vertical":
            super().__init__(parent, width=thickness, highlightthickness=0,
                             borderwidth=0, background=self.TROUGH, **kw)
        else:
            super().__init__(parent, height=thickness, highlightthickness=0,
                             borderwidth=0, background=self.TROUGH, **kw)
        self.bind("<Configure>", lambda e: self._draw())
        self.bind("<ButtonPress-1>", self._press)
        self.bind("<B1-Motion>", self._motion)
        self.bind("<ButtonRelease-1>", self._release)
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)

    # ---- 几何
    def _len(self):
        return self.winfo_height() if self.orient == "vertical" else self.winfo_width()

    def _thumb(self):
        L = self._len()
        if L <= 0:
            return 0, 0
        a, b = self.first, self.last
        x0, x1 = int(a * L), int(b * L)
        if x1 - x0 < 20:                      # 滑块最短 20 px
            x1 = min(L, x0 + 20)
            x0 = max(0, x1 - 20)
        return x0, x1

    def _draw(self):
        self.delete("all")
        L = self._len()
        if L <= 0:
            return
        color = self.THUMB_HOVER if self._hover else self.THUMB
        if self.last - self.first >= 0.999:    # 不用滚：只留槽
            return
        x0, x1 = self._thumb()
        pad = 2
        if self.orient == "vertical":
            w = self.winfo_width()
            self.create_rectangle(pad, x0 + pad, w - pad, x1 - pad,
                                  fill=color, outline="")
        else:
            h = self.winfo_height()
            self.create_rectangle(x0 + pad, pad, x1 - pad, h - pad,
                                  fill=color, outline="")

    # ---- 外部接口（和 ttk.Scrollbar 一样）
    def set(self, first, last):
        try:
            self.first, self.last = float(first), float(last)
        except (TypeError, ValueError):
            return
        self._draw()

    def get(self):
        return self.first, self.last

    # ---- 鼠标
    def _pos(self, ev):
        return ev.y if self.orient == "vertical" else ev.x

    def _press(self, ev):
        L = self._len()
        if L <= 0 or not self._cmd:
            return
        p = self._pos(ev)
        x0, x1 = self._thumb()
        if x0 <= p <= x1:
            self._drag = (p, self.first)
        else:
            self._cmd("scroll", 1 if p > x1 else -1, "pages")

    def _motion(self, ev):
        if not self._drag or not self._cmd:
            return
        L = self._len()
        p0, f0 = self._drag
        frac = f0 + (self._pos(ev) - p0) / float(L)
        self._cmd("moveto", max(0.0, min(1.0, frac)))

    def _release(self, ev=None):
        self._drag = None

    def _enter(self, ev=None):
        self._hover = True
        self._draw()

    def _leave(self, ev=None):
        self._hover = False
        self._draw()


def thin_sb(parent, orient, command, width=10):
    """细滚动条：自绘，10 px，无箭头。"""
    return ThinScroll(parent, orient=orient, command=command, thickness=width)


def attach_scroll(wrap, widget):
    """控件靠左撑满、右侧挂一条竖直滚动条（各页表格共用的样板）。"""
    sb = thin_sb(wrap, "vertical", widget.yview)
    widget.configure(yscrollcommand=sb.set)
    widget.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return sb


def _span_groups(addrs, size, window):
    """把一批地址按「同一窗口内」分组，返回 [(起点, [地址…]), …]。"""
    pending = sorted(set(addrs))
    groups, i = [], 0
    while i < len(pending):
        lo = pending[i]
        j = i + 1
        while j < len(pending) and pending[j] + size - lo <= window:
            j += 1
        groups.append((lo, pending[i:j]))
        i = j
    return groups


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


def mem_avail():
    """当前可用内存（物理 / 可提交，取小者），单位字节；拿不到返回 0。"""
    class _MS(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
    st = _MS()
    st.dwLength = ctypes.sizeof(st)
    try:
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            return 0
    except Exception:                        # noqa: BLE001
        return 0
    return int(min(st.ullAvailPhys, st.ullAvailPageFile))


MEM_RESERVE = 0.7        # 最多允许吃掉可用内存的 70%，剩下的留给系统和 Tk


def mem_guard(need, what="这次搜索"):
    """开搜前预估：要的比可用内存多就直接报错，不要等它卡死/撑爆。"""
    avail = mem_avail()
    if avail and need > avail * MEM_RESERVE:
        raise NxError("%s预计要 %s 内存，当前可用只有 %s（已预留给系统 30%%）。\n"
                      "请缩小范围、换小一点的类型，或先用「未知初始值」再筛。"
                      % (what, mb(need), mb(avail)))


def fmt_n(n):
    """候选数用人话显示：17.18 亿 / 1718 万 / 1234。"""
    n = int(n)
    if n >= 100000000:
        return _trim("%.2f" % (n / 100000000.0)) + " 亿"
    if n >= 10000:
        return _trim("%.1f" % (n / 10000.0)) + " 万"
    return str(n)


def _trim(s):
    return s.rstrip("0").rstrip(".") if "." in s else s


# ---- 未知初始值：快照引擎
# 值按槽存成一份 typed array，地址不单独存，只存「段起点 + 槽数」，用到再算——
# 这是 CE 内存占得少的原因：一个槽只占 槽宽 字节，而不是「8 字节地址 + 槽值」。
# 逐槽比较全部走大整数按位运算（C 速度），不写 Python 循环。
TC_OF = {1: "B", 2: "H", 4: "I", 8: "Q"}
_TAB_NZ = bytes([0] + [1] * 255)            # 非零字节 → 1，零 → 0
_TAB_HI = bytes([0] * 128 + [1] * 128)      # 0x80 → 1，其它 → 0
_TAB_NZH = bytes([0] + [0x80] * 255)        # 非零字节 → 0x80，零 → 0
_TAB_Z = bytes([1] + [0] * 255)             # 零字节 → 1，非零 → 0
_TAB_ZH = bytes([0x80] + [0] * 255)         # 零字节 → 0x80，非零 → 0
_LANE0 = {w: (b"\x00" * (w - 1)) + b"\x80" for w in (1, 2, 4, 8)}


def _xor_bytes(a, b):
    """等长 bytes 逐字节异或（走大整数）。"""
    if a == b:
        return bytes(len(a))
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(
        len(a), "little")


def _lanes_ge(A, B, n, w, H, full):
    """每槽 w 字节（小端、无符号）：返回每槽最高位 = 1 的掩码，表示 A >= B。"""
    t = ((A | H) - (B & (full ^ H))) & full
    xe = (A ^ B) & H
    return (((A & H) & (full ^ B)) | (t & H & (H ^ xe))) & H


def _cmp_bits(A, B, n, w, kind, H, full):
    gab = _lanes_ge(A, B, n, w, H, full)
    if kind == "ge":
        return gab
    gba = _lanes_ge(B, A, n, w, H, full)
    if kind == "lt":
        return gba & (gab ^ H)
    if kind == "gt":
        return gab & (gba ^ H)
    return gba                                       # le


def _bits_to_mask(M, n, w):
    """每槽最高位掩码 → 每槽 1 字节的 0/1 掩码。"""
    return (((M >> (8 * (w - 1))).to_bytes(n * w, "little"))[0::w]).translate(_TAB_HI)


def _changed_from_xor(x, size, n):
    """异或结果 → 每槽 1 字节掩码：1 = 这个槽变了。"""
    if size == 1:
        return x.translate(_TAB_NZ)
    Mi = int.from_bytes(x.translate(_TAB_NZH), "little")
    acc = Mi
    sh = 8
    while sh < size * 8:
        acc |= Mi << sh
        sh += 8
    return _bits_to_mask(acc, n, size)


def _equal_from_xor(x, size, n):
    """异或结果 → 每槽 1 字节掩码：1 = 这个槽一个字节都没变（相等）。

    和 _changed_from_xor 是同一套位运算，只是把「或归约」换成「与归约」，
    省掉对整块再做一次取反 translate。
    """
    if size == 1:
        return x.translate(_TAB_Z)
    Mi = int.from_bytes(x.translate(_TAB_ZH), "little")
    acc = Mi
    sh = 8
    while sh < size * 8:
        acc &= Mi << sh
        sh += 8
    return _bits_to_mask(acc, n, size)


_CONST_CACHE = {}


def _const_int(v, w, n):
    """把常数按槽宽重复 n 次打包成大整数（同尺寸的块复用）。"""
    key = (v, w, n)
    got = _CONST_CACHE.get(key)
    if got is None:
        pat = v.to_bytes(w, "little") * n
        got = (pat, int.from_bytes(pat, "little"))
        if len(_CONST_CACHE) > 32:
            _CONST_CACHE.clear()
        _CONST_CACHE[key] = got
    return got


def snap_mask(oldb, newb, size, cond, value, value2=None):
    """一块内存每个槽是否保留：返回 (掩码, None) 或 (None, True=全留 / False=全丢)。"""
    n = len(newb) // size
    if n <= 0:
        return (None, False)
    if cond in (C_SAME, C_DIFF):
        if oldb == newb:
            return (None, cond == C_SAME)
        x = _xor_bytes(oldb, newb)
        return ((_equal_from_xor(x, size, n), None) if cond == C_SAME
                else (_changed_from_xor(x, size, n), None))
    H = int.from_bytes(_LANE0[size] * n, "little")
    full = (1 << (8 * size * n)) - 1
    A = int.from_bytes(newb, "little")
    if cond in (C_INC, C_DEC):
        O = int.from_bytes(oldb, "little")
        M = _cmp_bits(A, O, n, size, "gt" if cond == C_INC else "lt", H, full)
        return (_bits_to_mask(M, n, size), None)
    lim = 1 << (8 * size)
    if cond == C_BTW:
        if value is None or value2 is None:
            return (None, True)
        # 值/至 谁大谁小都行，和「首次搜索 / 再次搜索」保持一致
        lo, hi = (value, value2) if value <= value2 else (value2, value)
        if hi < 0 or lo >= lim:
            return (None, False)
        lo = max(0, lo)
        hi = min(lim - 1, hi)
        Ml = _cmp_bits(A, _const_int(lo, size, n)[1], n, size, "ge", H, full)
        Mh = _cmp_bits(A, _const_int(hi, size, n)[1], n, size, "le", H, full)
        return (_bits_to_mask(Ml & Mh, n, size), None)
    if value is None:
        return (None, True)
    if value < 0:                                    # 比任何槽都小
        return (None, cond in (C_GT, C_GE, C_NE))
    if value >= lim:                                 # 比任何槽都大
        return (None, cond in (C_LT, C_LE, C_NE))
    B = _const_int(value, size, n)[1]
    if cond in (C_EQ, C_NE):
        x = _xor_bytes(newb, B.to_bytes(len(newb), "little"))
        if cond == C_EQ:
            return (_equal_from_xor(x, size, n), None)
        return (_changed_from_xor(x, size, n), None)
    kind = {C_GT: "gt", C_GE: "ge", C_LT: "lt", C_LE: "le"}[cond]
    return (_bits_to_mask(_cmp_bits(A, B, n, size, kind, H, full), n, size), None)


class SnapScan:
    """未知初始值的结果：只存「段起点 + 槽数」和一份值数组，地址按需算出来。

    对上层来说它是只读序列：len / 下标 / 切片 / in / 迭代 都能用；
    内存 = 「槽数 × 槽宽」（值）+ 「段数 × 24 字节」（段表），
    而不是给每个槽再存一个 8 字节地址。段表用 array 存，散得很开时也不会吃爆。
    """

    def __init__(self, bases, counts, size, tc=None, vals=None, fkind=False):
        self.bases = array("Q", bases)
        self.counts = array("Q", counts)
        self.size = size
        self.tc = tc or TC_OF.get(size, "Q")
        self.vals = vals
        self.fkind = fkind
        self.total = sum(self.counts)
        self.nbytes = self.total * size
        self._starts = None

    def _cum(self):
        """每段的起始序号（惰性算，只存一份 array）。"""
        if self._starts is None:
            st = array("Q")
            acc = 0
            for c in self.counts:
                st.append(acc)
                acc += c
            self._starts = st
        return self._starts

    def __len__(self):
        return self.total

    def __bool__(self):
        return self.total > 0

    def _seg_of(self, i):
        k = bisect.bisect_right(self._cum(), i) - 1
        if k < 0 or k >= len(self.bases):
            raise IndexError(i)
        return k

    def addr(self, i):
        if i < 0:
            i += self.total
        if not 0 <= i < self.total:
            raise IndexError(i)
        k = self._seg_of(i)
        return self.bases[k] + (i - self._cum()[k]) * self.size

    def __getitem__(self, i):
        if isinstance(i, slice):
            lo, hi, _st = i.indices(self.total)
            out = array("Q")
            idx = lo
            starts = self._cum()
            while idx < hi:
                k = bisect.bisect_right(starts, idx) - 1
                base = self.bases[k]
                off = idx - starts[k]
                n = min(self.counts[k] - off, hi - idx)
                st = base + off * self.size
                out.extend(array("Q", range(st, st + n * self.size, self.size)))
                idx += n
            return out
        return self.addr(i)

    def __iter__(self):
        for k in range(len(self.bases)):
            base = self.bases[k]
            for a in range(base, base + self.counts[k] * self.size, self.size):
                yield a

    def index(self, a):
        k = bisect.bisect_right(self.bases, a) - 1
        if k < 0:
            return -1
        base = self.bases[k]
        d = a - base
        if d < 0 or d % self.size or d // self.size >= self.counts[k]:
            return -1
        return self._cum()[k] + d // self.size

    def __contains__(self, a):
        return self.index(a) >= 0

    def without(self, a):
        """去掉一个地址，返回新的快照（原对象不动，撤销历史还指着它）。"""
        i = self.index(a)
        if i < 0:
            return self
        k0 = self._seg_of(i)
        bases, counts = [], []
        for k in range(len(self.bases)):
            base, cnt = self.bases[k], self.counts[k]
            if k != k0:
                bases.append(base)
                counts.append(cnt)
                continue
            j = (a - base) // self.size
            if j:
                bases.append(base)
                counts.append(j)
            if j + 1 < cnt:
                bases.append(base + (j + 1) * self.size)
                counts.append(cnt - j - 1)
        vals = None
        if self.vals is not None:
            vals = self.vals[:i * self.size] + self.vals[(i + 1) * self.size:]
        return SnapScan(bases, counts, self.size, self.tc, vals, self.fkind)


# ====================================================================== 位图结果
BIT_DENSE = 20000000        # 命中超过这个数就从「地址数组」切到位图（数组最大约 240 MB）
POP8 = bytes(bin(i).count("1") for i in range(256))


class BitHits:
    """稠密结果：只记「哪些槽中了」，地址 = 段起点 + 序号 × 步长。

    对上层是只读序列（len / 下标 / 切片 / in / 迭代），
    内存 = 槽数 ÷ 8 字节，和命中多少条无关，一个地址都不存。
    """

    __slots__ = ("segs", "bases", "step", "starts", "bits", "total",
                 "_n", "_rank", "extra")

    def __init__(self, segs, step, bits=None, n=None, extra=None):
        self.segs = [(int(a), int(c)) for a, c in segs if c > 0]
        self.bases = array("Q", [a for a, _c in self.segs])
        st = array("Q")
        acc = 0
        for _a, c in self.segs:
            st.append(acc)
            acc += c
        self.starts = st
        self.step = int(step) or 1
        self.total = acc
        self.bits = bytearray((acc + 7) // 8) if bits is None else bits
        self._n = n
        self._rank = None
        self.extra = array("Q") if extra is None else extra

    # ---- 基本信息 --------------------------------------------------
    def count(self):
        if self._n is None:
            self._n = (self._rank_arr()[-1] if self.total else 0) + len(self.extra)
        return self._n

    def __len__(self):
        return self.count()

    def __bool__(self):
        return self.count() > 0

    def __repr__(self):
        return "<BitHits %d/%d>" % (self.count(), self.total)

    def nbytes(self):
        return len(self.bits) + 16 * len(self.segs)

    # ---- 槽 ↔ 地址 --------------------------------------------------
    def slot_of(self, a):
        """地址 → 全局槽序号；不在槽网格上返回 -1。"""
        k = bisect.bisect_right(self.bases, a) - 1
        if k < 0:
            return -1
        base, cnt = self.segs[k]
        d = a - base
        if d < 0 or d % self.step:
            return -1
        s = d // self.step
        return -1 if s >= cnt else self.starts[k] + s

    def addr_of_slot(self, slot):
        k = bisect.bisect_right(self.starts, slot) - 1
        if k < 0:
            k = 0
        base, _cnt = self.segs[k]
        return base + (slot - self.starts[k]) * self.step

    # ---- 置位 -------------------------------------------------------
    def set_slot_range(self, s0, n):
        """[s0, s0+n) 个槽全部置 1：整字节填充走 C 级切片，很快。"""
        if n <= 0 or s0 < 0:
            return
        e = min(s0 + n, self.total)
        n = e - s0
        if n <= 0:
            return
        j0, j1 = s0 >> 3, (e - 1) >> 3
        b = self.bits
        if j0 == j1:
            b[j0] |= ((1 << n) - 1) << (s0 & 7)
            return
        b[j0] |= (0xFF << (s0 & 7)) & 0xFF
        if j1 - j0 > 1:
            b[j0 + 1:j1] = b"\xff" * (j1 - j0 - 1)
        b[j1] |= (1 << (((e - 1) & 7) + 1)) - 1

    def set_addr_run(self, addr, n):
        """从地址 addr 起连续 n 个槽置 1；不在网格上的单独记进 extra。"""
        if n <= 0:
            return
        s = self.slot_of(addr)
        if s < 0 or s + n > self.total:
            for i in range(n):
                self.extra.append(addr + i * self.step)
            return
        self.set_slot_range(s, n)

    # ---- 统计 / 定位 ------------------------------------------------
    def _rank_arr(self):
        """每 512 字节（4096 槽）累计一次，翻页用。"""
        if self._rank is None:
            r = array("Q")
            acc = 0
            b = self.bits
            for i in range(0, len(b), 512):
                r.append(acc)
                acc += int.from_bytes(b[i:i + 512], "little").bit_count()
            r.append(acc)
            self._rank = r
        return self._rank

    def _before(self, slot):
        """第 slot 个槽前面有多少个命中。"""
        j = slot >> 12                    # 512 字节 = 4096 槽
        r = self._rank_arr()
        acc = r[j] if j < len(r) else r[-1]
        lo, hi = (j << 12) >> 3, slot >> 3
        if hi > lo:
            acc += int.from_bytes(self.bits[lo:hi], "little").bit_count()
        rest = slot & 7
        if rest and hi < len(self.bits):
            acc += POP8[self.bits[hi] & ((1 << rest) - 1)]
        return acc

    def _kth_slot(self, i):
        """第 i 个命中所在的槽序号。"""
        r = self._rank_arr()
        j = max(0, bisect.bisect_right(r, i) - 1)
        rest = i - r[j]
        b = self.bits
        pos = j << 9
        end = min(len(b), pos + 512)
        while pos < end:
            v = b[pos]
            if v:
                c = POP8[v]
                if rest >= c:
                    rest -= c
                else:
                    o = 0
                    while o < 8:
                        if (v >> o) & 1:
                            if rest == 0:
                                return (pos << 3) + o
                            rest -= 1
                        o += 1
            pos += 1
        raise IndexError(i)

    def addr(self, i):
        nx = self.count()
        if i < 0:
            i += nx
        if not 0 <= i < nx:
            raise IndexError(i)
        main_n = nx - len(self.extra)
        if i >= main_n:
            return self.extra[i - main_n]
        return self.addr_of_slot(self._kth_slot(i))

    def index(self, a):
        s = self.slot_of(a)
        if 0 <= s < self.total and (self.bits[s >> 3] >> (s & 7)) & 1:
            return self._before(s)
        if self.extra:
            try:
                return self.count() - len(self.extra) + self.extra.index(a)
            except ValueError:
                pass
        return -1

    def __contains__(self, a):
        return self.index(a) >= 0

    def addrs(self, start, n):
        """从第 start 个命中起取 n 个地址。"""
        out = array("Q")
        if n <= 0 or start < 0:
            return out
        nx = self.count()
        if start >= nx:
            return out
        main_n = nx - len(self.extra)
        if start < main_n:
            slot = self._kth_slot(start)
            b = self.bits
            pos, o = slot >> 3, slot & 7
            while pos < len(b) and len(out) < n:
                v = b[pos]
                while o < 8 and len(out) < n:
                    if (v >> o) & 1:
                        s = (pos << 3) + o
                        if s < self.total:
                            out.append(self.addr_of_slot(s))
                    o += 1
                pos += 1
                o = 0
        if len(out) < n and main_n <= nx:
            k = max(0, start - main_n)
            out.extend(self.extra[k:k + (n - len(out))])
        return out

    def __getitem__(self, i):
        if isinstance(i, slice):
            lo, hi, _st = i.indices(self.count())
            return self.addrs(lo, hi - lo)
        return self.addr(i)

    def __iter__(self):
        nx = self.count()
        i = 0
        while i < nx:
            for a in self.addrs(i, 65536):
                yield a
            i += 65536

    def to_array(self):
        """展开成地址数组（只在结果已经不多时用）。"""
        out = array("Q")
        b = self.bits
        for k, (base, cnt) in enumerate(self.segs):
            s0 = self.starts[k]
            lo = s0 >> 3
            hi = min(len(b), (s0 + cnt + 7) >> 3)
            for j in range(lo, hi, 512):
                e = min(hi, j + 512)
                x = int.from_bytes(b[j:e], "little")
                if not x:
                    continue
                while x:
                    lsb = x & -x
                    slot = (j << 3) + lsb.bit_length() - 1
                    if s0 <= slot < s0 + cnt:
                        out.append(base + (slot - s0) * self.step)
                    x ^= lsb
        out.extend(self.extra)
        return out

    # ---- 修改：都返回新对象，撤销历史还指着旧对象 --------------------
    def without(self, a):
        i = self.index(a)
        if i < 0:
            return self
        n = self.count() - 1
        s = self.slot_of(a)
        if s < 0:
            ex = array("Q", self.extra)
            try:
                ex.remove(a)
            except ValueError:
                pass
            return BitHits(self.segs, self.step, self.bits, n, ex)
        bits = bytearray(self.bits)
        bits[s >> 3] &= 0xFF ^ (1 << (s & 7))
        return BitHits(self.segs, self.step, bits, n, self.extra)

    def and_in_place(self, other):
        """把交集直接写回自己（不再多分配一份位图），返回命中数；布局不对返回 -1。"""
        if not isinstance(other, BitHits) or other.segs != self.segs \
                or other.step != self.step:
            return -1
        a, b = self.bits, other.bits
        n = len(a)
        total = 0
        step = 8 << 20
        for i in range(0, n, step):
            k = min(step, n - i)
            x = (int.from_bytes(a[i:i + k], "little")
                 & int.from_bytes(b[i:i + k], "little"))
            a[i:i + k] = x.to_bytes(k, "little")
            total += x.bit_count()
        ex = array("Q")
        if other.extra:
            o = other.extra
            ex = array("Q", [a0 for a0 in self.extra if a0 in o])
        self.extra = ex
        self._n = total + len(ex)
        self._rank = None
        return self._n




def scan_runs(data, addr, size, step, cond, value, value2, fkind, needle, emit):
    """把一块内存里命中的槽区间逐个交给 emit(相对槽起点, 槽数)。

    槽 j 对应地址 addr + j × step，只有 (addr + i) % step == 0 的位置算槽。
    首次搜索和「再次筛选」共用这一份判定，两边结果永远一致。
    """
    n = len(data)
    if n < size:
        return
    if cond == C_EQ:
        if needle is None:
            needle = pack_val(value, size, fkind)
        run0 = last = -1
        i = data.find(needle)
        while i >= 0:
            if (addr + i) % step == 0:
                if run0 >= 0 and i == last + step:
                    last = i
                else:
                    if run0 >= 0:
                        emit(run0 // step, (last - run0) // step + 1)
                    run0 = last = i
            i = data.find(needle, i + 1)
        if run0 >= 0:
            emit(run0 // step, (last - run0) // step + 1)
        return
    if (not fkind and step == size and addr % size == 0
            and cond in (C_NE, C_GT, C_GE, C_LT, C_LE, C_BTW)):
        # 整块比较：1 字节走 translate、2 字节拆高低字节、4/8 字节拆字节平面
        k = (n // size) * size
        off = 0
        while off < k:
            m = min(8 << 20, k - off)
            piece = data[off:off + m]
            if size == 1:
                mask, flag = mask1(piece, cond, value, value2), None
                np_ = len(piece)
            elif size == 2:
                mask, flag = mask2(piece, cond, value, value2), None
                np_ = len(piece) // 2
            elif size in (4, 8):
                mask, flag = mask_n(piece, size, cond, value, value2), None
                np_ = len(piece) // size
            else:
                mask, flag = snap_mask(b"", piece, size, cond, value, value2)
                np_ = len(piece) // size
            base = off // size
            if mask is None:
                if flag:
                    emit(base, np_)
            else:
                pos = 0
                while True:
                    s = mask.find(b"\x01", pos)
                    if s < 0:
                        break
                    e = mask.find(b"\x00", s)
                    if e < 0:
                        e = np_
                    emit(base + s, e - s)
                    pos = e
            off += m
        return
    lo, hi = (min(value, value2), max(value, value2)) if cond == C_BTW else (value, value)
    run0 = last = -1
    for i in range(0, n - size + 1, step):
        v = unpack_val(data[i:i + size], size, fkind)
        if ((cond == C_BTW and lo <= v <= hi)
                or (cond == C_GT and v > value)
                or (cond == C_GE and v >= value)
                or (cond == C_LT and v < value)
                or (cond == C_LE and v <= value)
                or (cond == C_NE and v != value)):
            if run0 >= 0 and i == last + step:
                last = i
            else:
                if run0 >= 0:
                    emit(run0 // step, (last - run0) // step + 1)
                run0 = last = i
    if run0 >= 0:
        emit(run0 // step, (last - run0) // step + 1)


def block_runs(data, addr, size, step, cond, value, value2, fkind, needle=None):
    """scan_runs 的列表版（探针、以及命中不多时用；上亿条别用它，会占内存）。"""
    out = []
    scan_runs(data, addr, size, step, cond, value, value2, fkind, needle,
              lambda s, n: out.append((s, n)))
    return out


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
    is_emu = False               # 实机（Noexes）。UI 只看这个标志，不 import 具体类
    kind_name = ""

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
        """在 main 模块里找 GNU build-id note，返回 40 位十六进制 BID；找不到返回 ""（实机语义：
        读失败时接着用已读到的字节往下扫）。"""
        return scan_build_id(self.read, start, end, chunk, stop, retry_partial=True)

    def read_spans(self, addrs, size, window=None, progress=None):
        """批量读一批地址（再次筛选用）。

        实机每 READ 一次要一个网络往返（~44 ms），跟读多少字节关系不大，
        所以策略是「尽量少的来回」：
        窗口怎么取（实测，256 MB 范围、3000 个散开的候选）：
            64 KB  窗口 → 75 秒（4096 次往返，全耗在固定开销上）
            256 KB 窗口 → 23 秒
            1 MB   窗口 → 12 秒
            2 MB   窗口 → 9.2 秒（≈ 整段直读的速度）
        结论：每次 READ 有约 4.5 ms 固定开销，加上「读的字节 / 11 MB」，
        所以窗口越大越快，直到窗口本身大到白读太多。取 2~8 MB。
        """
        out = {}
        pending = sorted(set(addrs))
        if not pending:
            return out
        if window is None:
            span = pending[-1] + size - pending[0]
            gap = span / max(1, len(pending))          # 平均间距
            # 密：整段一次读（最多 4 MB）；散：按间距放大，1 ~ 8 MB
            window = min(max(span, 0x4000), 4 << 20) if gap <= 0x10000 \
                else min(max(int(gap) * 16, 2 << 20), 8 << 20)

        groups = _span_groups(pending, size, window)   # 和 FastNx 共用一份分组

        done = [0]

        def take(lo, items):
            """读 [lo, 最后一地址+size)；失败就二分，不会整组退成逐条。"""
            hi = items[-1] + size
            data, err = self.read(lo, hi - lo)
            if not err:
                for a in items:
                    off = a - lo
                    out[a] = data[off:off + size] if off + size <= len(data) else None
            elif len(items) == 1:
                d, e = self.read(items[0], size)
                out[items[0]] = None if e or len(d) < size else d
            else:
                mid = len(items) // 2
                take(lo, items[:mid])
                take(items[mid], items[mid:])

        for lo, items in groups:
            take(lo, items)
            done[0] += len(items)
            if progress:
                progress(done[0], len(pending))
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


# ====================================================================== 模拟器后端
GDB_HEX_RE = re.compile(r"^[0-9A-Fa-f]*$")
GDB_RANGE_RE = re.compile(r"(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)\s+(\S+)(.*)")


class GdbNx(object):
    """eden / yuzu 系模拟器的 GDB Stub 后端（GDB Remote Serial Protocol）。

    接口和 Nx 对齐，上层（搜索 / 内存 / 监视 / 指针 / 金手指）不用改：
        prepare()  read()  write()  read_spans()  all_regions()
        main_addr  heap_addr  tid  build_id()

    映射来自 eden 的 monitor 扩展 `qRcmd,mappings`，格式：
        0x0084a96000 - 0x0085bccfff r-x Code ----- [0, 0]
    """

    GDB_PORT = 6543
    PACKET = 0x4000          # qSupported 报的 PacketSize=4000（十六进制）= 16 KB
    MAIN_MIN = 0x10000       # 小于 64 KB 的可执行段是 rtld / stub，不算主程序
    DUMP_HEAP_CAP = 0x10000000   # 抓指针对时堆最多扫前 256 MB（GDB 只有 16 MB/s）

    is_emu = True            # 模拟器（GDB Stub）。接口名字和 Nx 对齐，但实现完全分开
    kind_name = "模拟器·GDB"

    def __init__(self, host="127.0.0.1", port=GDB_PORT, timeout=8.0):
        self.host, self.port = host, port
        self.timeout = timeout
        self.lock = threading.RLock()
        self.buf = b""
        self.maps = []            # [(start, end, perm, name)]
        self.main_addr = 0
        self.heap_addr = 0
        self.heap_end = 0
        self.last_dump_note = ""
        self.tid = 0
        self.pid = 0
        self.running = True
        self.diag = []
        self.broken = False
        # 数据观察点（读写追踪这个地址）
        self.watch_hits = []
        self.watch_error = ""
        self.watch_dense = False
        self._watch_used = False      # 本次连接装过观察点（关窗时要确保拆干净）
        self.watch_running = False
        self.watch_addr = 0
        self.watch_size = 0
        self.watch_kind = "w"
        self.watch_max = 2000
        self._watch_on = False
        self._pending = []
        self._watch_stop = threading.Event()
        self._watch_thread = None
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as e:
            raise NxError("连不上模拟器 %s:%d（%s）\n\n"
                          "1. 确认模拟器已经在运行游戏；\n"
                          "2. 确认设置里勾上了 Enable GDB Stub；\n"
                          "3. 如果模拟器开着、端口却拒绝连接，说明它的 GDB stub 已经退出。"
                          % (host, port, e))
        self.sock.settimeout(timeout)
        for cmd, t in (("qSupported:multiprocess+;swbreak+;hwbreak+", 4),
                       ("?", 3)):
            try:
                self.command(cmd, timeout=t)
            except NxError:
                pass

    # ---------- RSP ----------
    def _send(self, payload):
        data = payload.encode()
        self.sock.sendall(b"$" + data + b"#%02x" % (sum(data) & 0xFF))

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise NxError("模拟器关闭了 GDB 连接")
        self.buf += chunk

    def _read_packet(self):
        while True:
            while self.buf[:1] in (b"+", b"-"):
                if self.buf[:1] == b"-":
                    raise NxError("GDB 收到 NAK")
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
            try:
                self.sock.sendall(b"+")
            except OSError:
                pass
            return payload.decode("ascii", "replace")

    def command(self, payload, timeout=None):
        with self.lock:
            if not self.sock:
                raise NxError("GDB 尚未连接")
            old = self.sock.gettimeout()
            if timeout is not None:
                self.sock.settimeout(timeout)
            try:
                self._send(payload)
                return self._read_packet()
            except OSError as e:
                raise NxError("%s 失败：%s" % (payload.split(",")[0], e))
            finally:
                try:
                    self.sock.settimeout(old)
                except OSError:
                    pass

    def monitor(self, text):
        """qRcmd：eden 回的是十六进制编码的文本"""
        try:
            r = self.command("qRcmd," + text.encode().hex(), timeout=8)
        except NxError:
            return ""
        if r and len(r) % 2 == 0 and GDB_HEX_RE.match(r):
            try:
                return bytes.fromhex(r).decode("utf-8", "replace")
            except ValueError:
                pass
        return r if r not in ("OK", "") else ""

    def _ensure_running(self):
        """映表枚举 / monitor 命令可能让模拟器把 CPU 挂住：做完后放行一次。

        用户主动停住的（断点，running=False）不放，免得偷偷把游戏甩走。
        """
        if getattr(self, "running", True) is False:
            return
        self._continue()

    def _continue(self):
        """放行：运行中不会有回包，所以只发不等"""
        with self.lock:
            try:
                self._send("c")
                self.sock.settimeout(0.15)
                try:
                    self.sock.recv(64)
                except OSError:
                    pass
                self.sock.settimeout(self.timeout)
            except OSError:
                pass
        self.running = True

    # ---------- 内存 ----------
    def read(self, addr, size, strict=False):
        out = bytearray()
        done = 0
        while done < size:
            n = min(self.PACKET, size - done)
            try:
                r = self.command("m%x,%x" % (addr + done, n))
            except NxError:
                return bytes(out), 1
            if not r or not GDB_HEX_RE.match(r) or len(r) % 2:
                return bytes(out), 1
            out += bytes.fromhex(r)
            done += n
        return bytes(out), 0

    def write(self, addr, data):
        data = bytes(data)
        done = 0
        while done < len(data):
            part = data[done:done + self.PACKET]
            r = self.command("M%x,%x:%s" % (addr + done, len(part), part.hex().upper()))
            if r != "OK":
                raise NxError("写 0x%X 失败：%r" % (addr + done, r))
            done += len(part)
        return 0

    def read_spans(self, addrs, size, window=0x1000, progress=None):
        out = {}
        groups = _span_groups(addrs, size, window)
        for n, (lo, items) in enumerate(groups, 1):
            span = items[-1] + size - lo
            data, err = self.read(lo, span)
            if not err:
                for a in items:
                    off = a - lo
                    out[a] = data[off:off + size] if off + size <= len(data) else None
            else:
                for a in items:
                    d, e2 = self.read(a, size)
                    out[a] = None if e2 or len(d) < size else d
            if progress:
                progress(n, len(groups))
        return out

    # ---------- 写 ----------
    def poke(self, addr, value, size):
        """和 Nx.poke 同名同义（固定宽度写）。"""
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]
        self.write(addr, struct.pack(fmt, value & ((1 << (size * 8)) - 1)))
        return 0

    rc_text = Nx.rc_text              # 状态码文案两边共用

    def _main_span(self):
        """main 模块的连续可读范围 (起, 止)：判断「源地址在不在 main 里」用。"""
        lo = self.main_addr
        if not lo:
            return 0, 0
        hi = lo
        for r in self.all_regions():
            if not r.readable or r.end <= hi:
                continue
            if r.addr - hi > 0x10000:
                if r.addr > hi:
                    break
                continue
            hi = r.end
        return lo, min(hi, lo + 0x4000000)

    def _heap_span(self):
        if self.heap_addr and self.heap_end > self.heap_addr:
            return self.heap_addr, self.heap_end
        heap = [(r.addr, r.end) for r in self.all_regions()
                if r.type == 0x05 and r.readable]
        if not heap:
            return 0, 0
        return min(a for a, _ in heap), max(b for _, b in heap)

    def dump_ptr(self, on_block=None, progress=None, stop=None):
        """0x19 只有 Noexes 有；GDB 后端自己扫一遍（带宽 16 MB/s，所以只扫堆开头）。"""
        regs = sorted(self.all_regions(), key=lambda r: r.addr)
        mlo, mhi = self._main_span()
        hlo, hhi = self._heap_span()
        # 模拟器的堆是整块预留的（几 GB，大部分是没写过的 0），GDB 带宽只有
        # 10~16 MB/s，全扫要几分钟；游戏对象都在低地址那头，所以只扫开头这一段。
        hend = min(hhi, hlo + self.DUMP_HEAP_CAP) if hhi > hlo else 0
        note = ""
        if hhi > hend:
            note = ("堆只扫了前 %.0f MB（共 %.0f MB）"
                    % ((hend - hlo) / 1048576.0, (hhi - hlo) / 1048576.0))
        mlo, mhi, hlo, _he, total, rc, extra = scan_ptr_ranges(
            self.read, regs, mlo, mhi, hlo, hend, on_block, progress, stop)
        self.last_dump_note = note + ("  " + extra if note and extra else extra)
        return mlo, mhi, hlo, hhi, total, rc

    # ---------- 映射 ----------
    def mappings(self):
        text = self.monitor("mappings") or ""
        self.maps = []
        for line in text.splitlines():
            m = GDB_RANGE_RE.search(line)
            if m:
                # eden 给的是闭区间（0x…a000 - 0x…afff），这里存成右开区间
                self.maps.append((int(m.group(1), 16), int(m.group(2), 16) + 1,
                                  m.group(3), m.group(4).strip().split()[0]
                                  if m.group(4).strip() else "-"))
        return self.maps

    @staticmethod
    def _type_of(name):
        if name == "Code":
            return 0x03
        if name == "CodeData":
            return 0x04
        if name == "Normal":
            return 0x05
        if name == "ThreadLocal":
            return 0x0C
        if name == "Stack":
            return 0x13
        return 0x06                      # Shared / 其它

    def all_regions(self, refresh=False):
        """refresh=True 时强制重新向 stub 枚举（不然一直用连接时缓存的那份）。"""
        regs = []
        for a, b, perm, name in (self.mappings() if refresh
                                 else (self.maps or self.mappings())):
            if perm == "Free" or "r" not in perm.lower() or b <= a:
                continue
            p = (1 if "r" in perm else 0) | (2 if "w" in perm else 0) | (4 if "x" in perm else 0)
            regs.append(Region(a, b - a, self._type_of(name), p))
        regs.sort(key=lambda r: r.addr)
        return regs

    def _info(self):
        text = self.monitor("info") or ""
        self.diag.append(text.strip().splitlines()[0] if text.strip() else "info 无内容")
        m = re.search(r"Program Id:\s*(?:0x)?([0-9A-Fa-f]+)", text)
        if m:
            self.tid = int(m.group(1), 16)
        m = re.search(r"Process:\s*(?:0x)?([0-9A-Fa-f]+)", text)
        if m:
            self.pid = int(m.group(1), 16)
        m = re.search(r"Heap:\s*(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)", text)
        if m:
            self.heap_addr = int(m.group(1), 16)
            self.heap_end = int(m.group(2), 16)
        elif not self.heap_addr:
            m = re.search(r"Heap:\s*(?:0x)?([0-9A-Fa-f]+)", text)
            if m:
                self.heap_addr = int(m.group(1), 16)
        return text

    def libraries(self):
        """qXfer:libraries:read —— 有些 GDB Stub（yuzu 系）会给出模块名和基址。

        eden 回的是空表（<library-list></library-list>），所以只能当锦上添花。
        """
        out, off = [], 0
        for _ in range(16):
            try:
                r = self.command("qXfer:libraries:read::%x,%x" % (off, 0x2000))
            except NxError:
                break
            if not r:
                break
            tag, data = r[0], r[1:]
            out.append(data)
            off += len(data)
            if tag == "l":
                break
        mods = []
        for m in re.finditer(r"<library\b[^>]*>", "".join(out)):
            tag = m.group(0)
            name = re.search(r'name="([^"]*)"', tag)
            addr = re.search(r'addr="(0x[0-9A-Fa-f]+)"', tag)
            if name and addr:
                mods.append((name.group(1), int(addr.group(1), 16)))
        return mods

    def mapped(self, addr, size=1):
        """addr（到 addr+size）是不是落在已枚举的可读映射里。"""
        for a, b, perm, _name in (self.maps or []):
            if perm != "Free" and "r" in perm.lower() and a <= addr and addr + size <= b:
                return True
        return False

    # ---------- 等游戏加载 ----------
    def _pick_main(self):
        """选主模块，返回 (地址, 名字) 或 None。

        顺序（和 FRLG-test 的模拟器后端一致）：
          1. qXfer:libraries 里名字带 main 的那一条（有就直接用）
          2. 否则取地址最低、且不小于 64 KB 的可执行段 —— rtld 只有二三十 KB，跳过它
             就是主程序（和实机 Noexes 那条 cs[0]=rtld / cs[1]=main 的规则一致）。
             不能取最大段：SDK / il2cpp 那个库往往比主程序大好几倍。
        """
        try:
            for name, base in self.libraries():
                if "main" in (name or "").lower():
                    return base, name
        except (NxError, OSError):
            pass
        code = [r for r in self.mappings()
                if r[2] != "Free" and "x" in r[2] and r[1] - r[0] >= self.MAIN_MIN]
        if not code:
            return None
        start, stop, _perm, name = min(code, key=lambda r: r[0])
        return start, "%s %.1f MB" % (name, (stop - start) / 1048576.0)

    def wait_main(self, note=None, timeout=180.0, interval=1.0):
        """轮询映射，直到出现游戏主模块。"""
        end = time.time() + timeout
        last = "还没看到可执行段"
        while time.time() < end:
            try:
                pick = self._pick_main()
                if pick:
                    start, info = pick
                    data, err = self.read(start, 4)
                    if not err:
                        self.main_addr = start
                        if note:
                            note("主模块已就位：0x%X（%s）" % (start, info))
                        return start
                    last = "主模块还读不到"
                else:
                    last = "还没看到可执行段"
                if note:
                    note("等待游戏加载…（%s）" % last)
            except NxError as e:
                last = str(e)[:60]
            time.sleep(interval)
        raise NxError("等游戏加载超时（%d 秒，%s）" % (timeout, last))

    # ---------- 给上层用的接口 ----------
    def prepare(self, resume=True, note=None):
        self.diag = diag = []
        self._clear_stale_watch()           # 上次异常退出遗留的观察点（游戏一跑就停）
        self.wait_main(note=note)
        diag.append("主模块 0x%X" % self.main_addr)
        text = self._info()
        if not self.heap_addr:
            m = re.search(r"Heap:\s*(?:0x)?([0-9A-Fa-f]+)", text)
            if m:
                self.heap_addr = int(m.group(1), 16)
        diag.append("TID %016X  heap=0x%X" % (self.tid, self.heap_addr))
        regs = self.all_regions()
        diag.append("枚举到 %d 段映射" % len(regs))
        self._ensure_running()               # 枚举完再放行（枚举过程中模拟器会挂住 CPU）
        return self.pid, regs

    def build_id(self, start, end, chunk=0x20000, stop=None):
        """在给定范围里找 GNU build-id note（前 8 字节即可当文件名）"""
        return scan_build_id(self.read, start, end, chunk, stop)

    # ---------- 与 Nx 同名的方法（实现不同，接口一致）----------
    def pause(self):
        """0x03 中断。模拟器会回一个 stop 包，必须把它吃掉（而且可能夹着上一批读的残包，
        所以要一直读到 stop 包为止），否则后面的 m/M 会整体错位。"""
        with self.lock:
            try:
                self.sock.sendall(b"\x03")
                old = self.sock.gettimeout()
                self.sock.settimeout(0.4)
                end = time.time() + 1.5
                while time.time() < end:
                    try:
                        r = self._read_packet()
                    except (OSError, NxError):
                        break
                    if r[:1] in ("T", "S", "W", "X", "N"):
                        break
                try:
                    self.sock.settimeout(old)
                except OSError:
                    pass
            except OSError:
                pass
        self.running = False
        return 0

    def resume(self):
        self._continue()
        return 0

    # ---------- 数据观察点：读写追踪这个地址（模拟器专属，实机 Noexes 没这项能力）
    @staticmethod
    def _z_kind(size):
        return 8 if size >= 8 else (4 if size >= 4 else (2 if size >= 2 else 1))

    def _read_packet_timeout(self, timeout):
        """等一个包；超时就返回空串（不抛异常）。"""
        old = self.sock.gettimeout()
        self.sock.settimeout(timeout)
        try:
            return self._read_packet()
        except OSError:
            return ""
        finally:
            try:
                self.sock.settimeout(old)
            except OSError:
                pass

    def _z_set(self, on):
        """在目标已暂停时装/拆硬件观察点（Z2 写 / Z3 读）。"""
        if not self.watch_addr:
            return
        k = self._z_kind(self.watch_size)
        for ch, kind in (("Z3", "r"), ("Z2", "w")):
            if kind not in self.watch_kind:
                continue
            r = self._quiet_command("%s,%x,%d" % (ch if on else ch.lower(),
                                                 self.watch_addr, k))
            if on and not r.startswith("OK"):
                raise NxError("模拟器不支持%s观察点（回包 %r）"
                              % ("写" if kind == "w" else "读", r[:40]))
        self._watch_on = on

    def _quiet_command(self, payload, timeout=2.0):
        self._send(payload)
        return self._read_packet_timeout(timeout)

    def _stop_regs(self):
        """停下来时读全部寄存器（aarch64 的 g 包：34×8 字节 + cpsr）。"""
        r = self._quiet_command("g", timeout=2.0)
        if not r or not GDB_HEX_RE.match(r) or len(r) < 34 * 16:
            self._drain_packets(0.1)          # 可能混了 T 包，重试一次
            r = self._quiet_command("g", timeout=2.0)
        if not r or not GDB_HEX_RE.match(r) or len(r) < 34 * 16:
            return {}
        b = bytes.fromhex(r)
        out = {}
        for i in range(31):
            out["x%d" % i] = struct.unpack_from("<Q", b, i * 8)[0]
        out["sp"] = struct.unpack_from("<Q", b, 31 * 8)[0]
        out["pc"] = struct.unpack_from("<Q", b, 32 * 8)[0]
        if len(b) >= 34 * 8 + 4:
            out["cpsr"] = struct.unpack_from("<I", b, 33 * 8)[0]
        return out

    def watch_supported(self):
        return True

    def watch_start(self, addr, size, kind="w", max_hits=2000):
        """addr/size：要盯的字节；kind：r / w / rw；max_hits=0 表示不限次数。"""
        self.watch_stop()
        self.watch_addr, self.watch_size = addr, size
        self.watch_kind, self.watch_max = kind, max_hits
        self.watch_hits, self.watch_error = [], ""
        self.watch_dense = False
        self._watch_used = True
        self._watch_prev = b""
        self._pending = []
        self._watch_stop.clear()
        with self.lock:
            self.sock.sendall(b"\x03")              # 先停下来才能装观察点
            self._read_packet_timeout(0.6)
            self._z_set(True)
        self.watch_running = True
        self.running = True
        self._watch_thread = threading.Thread(target=self._watch_loop, daemon=True)
        self._watch_thread.start()
        return True

    # ---------- 断点 / 运行到（代码调试页用）
    def dbg_continue(self):
        self._send("c")
        self.running = True

    def dbg_stop(self):
        with self.lock:
            self.sock.sendall(b"\x03")
            self._read_packet_timeout(0.5)
        self.running = False

    def dbg_break(self, addr, on=True, resume=None):
        """Z0 断点：装/拆。返回是否成功。

        resume：装完/拆完要不要放行。None = 装就放行、拆就保持原样（原本在跑才继续）。
        这样「停在断点上按 F9 拆断点」不会再硬放行→立刻又撞同一个 brk。
        """
        was_running = bool(getattr(self, "running", False))
        if was_running:
            self.dbg_stop()                # 已经停着就别再发 0x03 掩一下
        self._drain_packets(0.12)          # 先吃掉残留包，不然 Z0 的回复会错位
        op = "Z0" if on else "z0"
        r = ""
        try:
            for _ in range(4):             # 回复里混了 T 包就当没收到，重发一次
                r = self._quiet_command("%s,%x,4" % (op, addr))
                if r.startswith("OK"):
                    break
                if r and not r.startswith("T"):
                    break
                self._drain_packets(0.08)
        finally:
            want = (on or was_running) if resume is None else resume
            if want:
                self.dbg_continue()
            else:
                self.running = False
        return r.startswith("OK")

    def dbg_step(self, timeout=2.0):
        """单步一条指令（目标必须停着）。返回停下时的 PC，0 = 没回包。"""
        with self.lock:
            self._send("s")
            self.running = False
            for _ in range(4):
                pkt = self._read_packet_timeout(timeout)
                if not pkt:
                    return 0
                if pkt.startswith("T"):
                    return self._pc_of(pkt) or 0
        return 0

    def dbg_step_over(self, timeout=6.0):
        """单步跳过：bl/blr/条件跳转在返回地址放临时断点跑过去，其余等于单步。

        对应 Breeze 的 Over（F10）：「runs a call as one step」。
        """
        with self.lock:
            regs = self._stop_regs()
            pc = regs.get("pc", 0)
            word = 0
            if pc:
                raw, err = self.read(pc, 4)
                if not err and len(raw) >= 4:
                    word = struct.unpack("<I", raw[:4])[0]
            op = word >> 26
            # bl / blx：0x25 0x35；b.cond 0x54；cbz 0x55 cbnz 0x56；tbz 0x5A tbnz 0x5B；blr
            falls = op in (0x25, 0x35, 0x54, 0x55, 0x56, 0x5A, 0x5B) or \
                (word & 0xFFFFFC1F) == 0xD63F0000
            if not pc or not falls:
                self._send("s")
                for _ in range(4):
                    pkt = self._read_packet_timeout(timeout)
                    if not pkt:
                        return 0
                    if pkt.startswith("T"):
                        return self._pc_of(pkt) or 0
                return 0
            ret = pc + 4
            r = self._quiet_command("Z0,%x,4" % ret)
            if not r.startswith("OK"):
                return 0
            try:
                self._send("c")
                end = time.time() + timeout
                while time.time() < end:
                    pkt = self._read_packet_timeout(0.3)
                    if pkt and pkt.startswith("T"):
                        return self._pc_of(pkt) or 0
                return 0
            finally:
                self._quiet_command("z0,%x,4" % ret)

    def _drain_packets(self, timeout=0.12):
        """把已经到达的残留包吃掉（最多几个）。"""
        for _ in range(8):
            if not self._read_packet_timeout(timeout):
                return

    def dbg_run_to(self, addr, timeout=8.0):
        """跑到 addr：临时断点 + 继续 + 等停下。返回停下时的 PC（0 = 超时）。"""
        self.dbg_stop()
        self._drain_packets(0.12)
        r = ""
        for _ in range(3):
            r = self._quiet_command("Z0,%x,4" % addr)
            if r and not r.startswith("T"):
                break
        if not r.startswith("OK"):
            self.dbg_continue()
            raise NxError("模拟器不支持 Z0 断点（%r）" % r[:40])
        self.dbg_continue()
        pkt = self._read_packet_timeout(timeout)
        self.dbg_stop()
        self._quiet_command("z0,%x,4" % addr)
        return (self._pc_of(pkt) or 0) if pkt.startswith("T") else 0

    def regs_now(self):
        """直接读寄存器（调用方负责先停下）。"""
        return self._stop_regs()

    def _clear_stale_watch(self):
        """上次异常退出可能把观察点 / 断点留在模拟器里（游戏一跑就停）——这里先清掉。"""
        c = getattr(self, "stale_watch", None)
        brk = [a for a in (getattr(self, "stale_breaks", None) or []) if a]
        if (not c or not isinstance(c, dict) or not c.get("addr")) and not brk:
            return
        try:
            with self.lock:
                self.sock.sendall(b"\x03")
                self._read_packet_timeout(0.3)
                fixed = 0
                for a in brk:            # 断点：z0 恢复原指令；换过连接时 eden 会回 E01
                    r = self._quiet_command("z0,%x,4" % a, timeout=0.8)
                    if r.startswith("OK"):
                        fixed += 1
                        continue
                if c and isinstance(c, dict) and c.get("addr"):
                    for size in (1, 2, 4, 8):
                        for op in ("z2", "z3"):
                            self._quiet_command("%s,%x,%d" % (op, c["addr"], size),
                                                timeout=0.8)
                self._send("c")
            if brk:
                self.diag.append("清掉了上次遗留的 %d 个断点" % len(brk))
            if c and c.get("addr"):
                self.diag.append("清掉了上次遗留的观察点 0x%X" % c["addr"])
        except (OSError, NxError):
            pass
        self.stale_watch = None
        self.stale_breaks = None

    def watch_stop(self):
        self._watch_stop.set()
        t = self._watch_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(4.0)      # 单步最多等 2 秒；给足时间，别在它爬到一半时抽掉 socket
        self._watch_thread = None
        self.watch_running = False
        self._pending = []
        try:
            if self._watch_on:
                with self.lock:
                    self.sock.sendall(b"\x03")
                    self._read_packet_timeout(0.6)
                    self._z_set(False)
                    self._send("c")
        except (OSError, NxError):
            pass
        self.running = True

    @staticmethod
    def _pc_of(pkt):
        """从 stop 包里取 PC（T 包的 0x20 号寄存器）。

        eden 的格式是 `T0520:2803...;1f:...;thread:4e;`：信号后面直接接寄存器，
        所以要先把前 3 个字符（T + 两位信号）去掉再按 `;` 分隔解析。
        """
        s = pkt or ""
        if not s.startswith("T"):
            return 0
        body = s[3:]
        for m in re.finditer(r"(?:^|;)([0-9A-Fa-f]{2}):([0-9A-Fa-f]+)", body):
            if int(m.group(1), 16) != 0x20:
                continue
            h = m.group(2)
            if len(h) % 2:
                h += "0"
            try:
                raw = bytes.fromhex(h)          # T 包里是小端字节序，不是数值
            except ValueError:
                return 0
            return int.from_bytes(raw[:8], "little")
        return 0

    def _skip_to_step_done(self, timeout):
        """单步期间可能夹着别的线程的 watch 命中：把它们先存起来，直到拿到単步完成的 T。"""
        end = time.time() + 3.0
        while time.time() < end:
            pkt = self._read_packet_timeout(timeout)
            if not pkt:
                return ""
            if pkt.startswith("T"):
                if "watch:" in pkt:
                    self._pending.append(pkt)
                    continue
                return pkt
        return ""

    def _step_over(self):
        """拿掉观察点 → 单步越过这条指令 → 装回去（不然后一步会原地反复命中）。"""
        if self._watch_on:
            self._z_set(False)
        self._send("s")
        pkt = self._skip_to_step_done(2.0)
        if not pkt:
            raise NxError("单步没有回包（模拟器可能停了）")
        if not self._watch_on and self.watch_addr and not self._watch_stop.is_set():
            self._z_set(True)

    def _access_kind(self, pc, raw=None):
        """这条指令到底是读还是写：看汇编助记符。判不出来返回 ""。

        同一条指令的访问类型永远一样，调用方按 PC 缓存就行，不会重复反汇编。
        """
        if raw is None:
            d, err = self.read(pc, 4)
            if err or len(d) < 4:
                return ""
            raw = d
        m = disasm_one(raw, pc).split(" ", 1)[0].lower()
        if not m or len(m) > 8:            # 没装 capstone 时是十六进制，不是助记符
            return ""
        if m.startswith("st") or m.startswith("swp") or m.startswith("cas"):
            return "写"
        if m.startswith("ld"):
            return "读"
        return ""

    def _watch_loop(self):
        label = {"r": "读", "w": "写", "rw": "读/写"}.get(self.watch_kind, "写")
        seen = {}
        times = []
        kinds = {}          # pc → 读/写：同一条指令只判一次
        try:
            with self.lock:
                self._send("c")                       # 放行；运行中不会有回包
            while not self._watch_stop.is_set():
                with self.lock:
                    if self._pending:
                        pkt = self._pending.pop(0)
                    else:
                        pkt = self._read_packet_timeout(0.25)
                    if not pkt or not pkt.startswith("T"):
                        continue
                    pc = self._pc_of(pkt)
                    regs = {}
                    if not pc:                     # 这版 stub 的 watch 包里不带 PC
                        regs = self._stop_regs()
                        pc = regs.get("pc", 0)
                    n_seen = seen.get(pc, 0)
                    seen[pc] = n_seen + 1
                    # 同一指令的重复命中只记次数，不每次读指令/内存/栈
                    rich = (n_seen == 0 or n_seen % 64 == 0)
                    raw, val, stack = b"", b"", b""
                    lr = sp = 0
                    if rich:
                        if not regs:
                            regs = self._stop_regs()
                            pc = regs.get("pc", pc) or pc
                        d, err = self.read(pc, 4)
                        if not err:
                            raw = d
                        if self.watch_size:
                            val = self.read(self.watch_addr, self.watch_size)[0] or b""
                        lr = regs.get("x30", 0)
                        sp = regs.get("sp", 0)
                        if sp:
                            stack = self.read(sp, 0x80)[0] or b""
                    before, self._watch_prev = self._watch_prev, val
                    mt = re.search(r"thread:([0-9A-Fa-f]+)", pkt)
                    # 选了「读写」时，按这条指令的真实访问类型分开标
                    lab = label
                    if self.watch_kind == "rw":
                        k = kinds.get(pc)
                        if k is None:
                            k = self._access_kind(pc, raw if rich else None) or ""
                            kinds[pc] = k
                        if k:
                            lab = k
                    self.watch_hits.append({
                        "n": len(self.watch_hits) + 1,
                        "time": time.time(),
                        "kind": lab,
                        "pc": pc,
                        "insn": disasm_one(raw, pc) if raw else "",
                        "raw": raw.hex().upper(),
                        "lr": lr,
                        "sp": sp,
                        "regs": {k: v for k, v in regs.items()
                                 if k.startswith("x") and k != "x30"},
                        "regs_all": regs,
                        "stack": stack,
                        "val": val.hex().upper(),
                        "before": before.hex().upper(),
                        "thread": mt.group(1) if mt else "",
                    })
                    if self.watch_max and len(self.watch_hits) >= self.watch_max:
                        self.watch_error = "已到 %d 次上限，自动停止" % self.watch_max
                        break
                    # 命中太密：只提醒，不停（一直监到手动停，和 Breeze 一样）
                    times.append(time.time())
                    if len(times) > 120:
                        del times[:-120]
                    if len(times) == 120 and times[-1] - times[0] < 2.0:
                        if not self.watch_dense:
                            self.watch_dense = True
                            self.watch_error = ("命中很密（60+ 次/秒），游戏会变卡；"
                                               "监视会继续跑，要停点「停止」")
                        if n_seen > 0 and len(self.watch_hits) > 50000:
                            self._step_over()      # 列表太大时重复命中降采样，防吃内存
                            self._send("c")
                            continue
                    self._step_over()
                    self._send("c")
        except NxError as e:
            self.watch_error = str(e)
        except OSError as e:
            self.watch_error = "连接断开：%s" % e
        finally:
            self.watch_running = False
            self.running = True
            try:
                with self.lock:
                    if self._watch_on:
                        self._z_set(False)
                    self._send("c")
            except (OSError, NxError, AttributeError):
                pass

    def current_pid(self):
        return self.pid, 0

    def titleid(self, pid=None):
        return self.tid, 0

    def attach(self, pid=None):
        return 0

    def detach(self):
        return 0

    def attached_pid(self):
        return self.pid, 0

    def close(self):
        """关连接前把观察点收掉、告诉 stub 调试器要走了（不然游戏会停在断点上）。"""
        try:
            if self.sock:
                if self._watch_on or self._watch_used:
                    self._watch_stop.set()
                    self.watch_running = False
                    try:
                        with self.lock:
                            self.sock.sendall(b"\x03")
                            self._read_packet_timeout(0.4)
                            self._z_set(False)      # z2/z3 撤一遍；没装过就是空操作
                            self._send("c")
                    except (OSError, NxError):
                        pass
                    self._watch_used = False
                try:                     # D = detach：stub 会清掉断点/观察点并让游戏继续
                    if not getattr(self, "running", True):
                        # 停着直接 detach，eden 的 stub 线程有时会直接退出（端口就没人监听了）
                        try:
                            self._send("c")
                            self.running = True
                            self._read_packet_timeout(0.05)
                        except (OSError, NxError):
                            pass
                    self._send("D")
                    self._read_packet_timeout(0.3)
                except (OSError, NxError):
                    pass
                self.sock.close()
        except OSError:
            pass
        self.sock = None


# ====================================================================== 指针对扫描（两个模拟器后端共用）
def ptr_slot_col(lo, hi):
    """返回 (字节序号 k, 该字节的最小值 a, 最大值 b)：用来抽列预筛。"""
    if hi <= lo:
        return None, 0, 0
    for k in range(7, -1, -1):
        a = (lo >> (8 * k)) & 0xFF
        b = ((hi - 1) >> (8 * k)) & 0xFF
        if a != b:
            break
    else:
        return None, 0, 0
    if b - a > 63:
        return None, 0, 0
    return k, a, b


def ptr_scan_block(data, base, terms, wide, buf):
    """扫一块内存，把「值落在 main / heap 里的 8 字节槽」收进 buf。

    做法：先把这个块里每个 8 字节槽的某一字节抽成一列（data[k::8]），
    用 translate 标出可能命中的位置，再用 memchr 找这些位置。
    —— 比 re.finditer 在字节流里扫快 3~4 倍（实测 232 MB/s → 800+ MB/s）。
    """
    unpack = struct.unpack_from
    for lo, hi, k, tbl in terms:
        col = data[k::8]
        if not col:
            continue
        mask = col.translate(tbl)
        pos = mask.find(1)
        add = buf.append
        while pos >= 0:
            off = pos * 8
            v = unpack("<Q", data, off)[0]
            if lo <= v < hi:
                add(base + off)
                add(v)
            pos = mask.find(1, pos + 1)
    if wide:                               # 区间太宽没法抽列，退回逐槽
        limit = len(data) - 7
        for lo, hi in wide:
            for off in range(0, max(0, limit), 8):
                v = unpack("<Q", data, off)[0]
                if lo <= v < hi:
                    buf.append(base + off)
                    buf.append(v)
    time.sleep(0)                          # 每块让出一次 GIL，界面不被拖住


def ptr_flush_pairs(buf, phase, on_block):
    """buf 是 [src, dst, src, dst, ...]，打包成 16 字节一对的块交给上层。"""
    if not buf:
        return 0
    block = struct.pack("<%dQ" % len(buf), *buf)
    del buf[:]
    if on_block:
        on_block(block, phase)
    return len(block)


def scan_ptr_ranges(read, regs, mlo, mhi, hlo, hhi,
                    on_block=None, progress=None, stop=None):
    """扫 main + heap，产出和 Noexes 0x19 同口径的「指针对」。

    read(addr, n) -> (bytes, err)。返回 (mlo, mhi, hlo, hhi, total, 0, note)。
    实机走 Nx.dump_ptr（0x19），两个模拟器后端都走这里。
    """
    ranges = [(a, b) for a, b in ((mlo, mhi), (hlo, hhi)) if b > a]
    terms, wide = [], []
    for lo, hi in ranges:
        k, a, b = ptr_slot_col(lo, hi)
        if k is None:
            wide.append((lo, hi))
        else:
            tbl = bytes(1 if a <= i <= b else 0 for i in range(256))
            terms.append((lo, hi, k, tbl))
    note = "有区间太大，退回逐槽扫（会慢）" if wide else ""
    total = 0
    aborted = False
    for phase, (lo, hi) in enumerate(ranges):
        buf = []
        for r in regs:
            if aborted:
                break
            a, b = max(r.addr, lo), min(r.end, hi)
            if b <= a:
                continue
            addr = a
            while addr < b:
                if stop and stop():
                    aborted = True
                    break
                n = min(0x2000000, b - addr)
                data, err = read(addr, n)
                if err or not data:
                    addr += n
                    continue
                ptr_scan_block(data, addr, terms, wide, buf)
                if len(buf) >= 0x80000:
                    total += ptr_flush_pairs(buf, phase, on_block)
                addr += len(data)
                if progress:
                    progress(addr - lo, hi - lo, aborted)
        total += ptr_flush_pairs(buf, phase, on_block)
        if aborted:
            break
    return mlo, mhi, hlo, hhi, total, 0, note


# ====================================================================== 模拟器直读（不靠 emuhost）
class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = (("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260))


k32 = ctypes.WinDLL("kernel32", use_last_error=True)
class MEMORY_BASIC(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD),
                ("Protect", wt.DWORD),
                ("Type", wt.DWORD)]


MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
READABLE_PROTECTS = (0x02, 0x04, 0x08, 0x20, 0x40, 0x80)
k32.VirtualQueryEx.argtypes = (wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC),
                               ctypes.c_size_t)
k32.VirtualQueryEx.restype = ctypes.c_size_t

k32.ReadProcessMemory.argtypes = (wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
k32.ReadProcessMemory.restype = wt.BOOL
k32.WriteProcessMemory.argtypes = (wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t))
k32.WriteProcessMemory.restype = wt.BOOL
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)

# ---------- 剪贴板：Tk 的 clipboard_append 在进程退出后会丢，这里写系统剪贴板
k32.GlobalAlloc.restype = ctypes.c_void_p
k32.GlobalAlloc.argtypes = (wt.UINT, ctypes.c_size_t)
k32.GlobalLock.restype = ctypes.c_void_p
k32.GlobalLock.argtypes = (ctypes.c_void_p,)
k32.GlobalUnlock.argtypes = (ctypes.c_void_p,)
k32.GlobalFree.argtypes = (ctypes.c_void_p,)
u32 = ctypes.WinDLL("user32", use_last_error=True)
u32.OpenClipboard.argtypes = (ctypes.c_void_p,)
u32.OpenClipboard.restype = wt.BOOL
u32.EmptyClipboard.restype = wt.BOOL
u32.SetClipboardData.restype = ctypes.c_void_p
u32.SetClipboardData.argtypes = (wt.UINT, ctypes.c_void_p)
u32.CloseClipboard.restype = wt.BOOL

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def disasm_all(data, addr):
    """反汇编成 [(地址, 4 字节, 助记符, 操作数)]。"""
    global _CS
    out = []
    if not data:
        return out
    if capstone is None:
        for off in range(0, len(data) - 3, 4):
            raw = data[off:off + 4]
            out.append((addr + off, raw, raw.hex().upper(), ""))
        return out
    if _CS is None:
        _CS = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for ins in _CS.disasm(bytes(data), addr):
        out.append((ins.address, ins.bytes, ins.mnemonic, ins.op_str))
    return out


def copy_to_clipboard(text):
    """把文字写进 Windows 剪贴板（CF_UNICODETEXT）。返回是否成功。

    Tk 的 clipboard_append 只是放进 Tk 自己的队列，进程一退内容就没了；
    这里直接调系统 API，关掉客户端也能粘。
    """
    data = str(text)
    if not data:
        return False
    try:
        buf = ctypes.create_unicode_buffer(data)
        size = ctypes.sizeof(buf)
        opened = False
        for _ in range(10):                 # 剪贴板偶尔被其它程序占着，重试一下
            if u32.OpenClipboard(None):
                opened = True
                break
            time.sleep(0.02)
        if not opened:
            return False
        try:
            u32.EmptyClipboard()
            h = k32.GlobalAlloc(GMEM_MOVEABLE, size)
            if not h:
                return False
            p = k32.GlobalLock(h)
            if not p:
                k32.GlobalFree(h)
                return False
            ctypes.memmove(p, buf, size)
            k32.GlobalUnlock(h)
            if not u32.SetClipboardData(CF_UNICODETEXT, h):
                k32.GlobalFree(h)      # 移交失败才自己释放
                return False
        finally:
            u32.CloseClipboard()
        return True
    except (OSError, ValueError):
        return False


def find_process(*names):
    """按 exe 名找进程（Task Manager 里那个名字），返回 (pid, exe) 或 (0, "")。"""
    TH32CS_SNAPPROCESS = 0x2
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == wt.HANDLE(-1).value:
        return 0, ""
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    want = [n.lower() for n in names]
    found = (0, "")
    try:
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            exe = entry.szExeFile
            low = exe.lower()
            if low in want or (not found[0] and any(low.startswith(w.split(".")[0])
                                                    for w in want)):
                found = (entry.th32ProcessID, exe)
                if low in want:
                    break
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return found


class FastNx(GdbNx):
    """模拟器直连：控制走 GDB Stub，内存走 “内存镜像” + ReadProcessMemory。

    emuhost 之所以快就是因为它这么干（它在模拟器进程里维护一份完整的内存镜像，
    再把它映射到自己的地址空间）。我们不需要它：
      monitor get fastmem → 镜像在模拟器进程里的宿主地址
      ReadProcessMemory(模拟器, 宿主地址 + guest地址) → 实测 2.5 GB/s（GDB 是 16 MB/s）
    写代码（可执行段）仍然走 GDB 的 M 包，模拟器才会丢掉那段指令的翻译；
    写普通内存直接 WriteProcessMemory。watch / 钩子后面也在这里加（Z2/Z3 + g）。
    """

    is_emu = True
    kind_name = "模拟器·直读"
    # 抓指针对时不用停游戏：我们是 ReadProcessMemory 直读镜像，不经过 GDB 包
    pause_for_dump = False
    PROC_NAMES = ("eden.exe", "yuzu.exe", "lichii.exe", "eglantine.exe",
                  "ryujinx.exe", "sudachi.exe", "suyu.exe")
    CHUNK = 0x2000000            # 搜索时一块 32 MB
    WORKERS = min(4, os.cpu_count() or 2)   # 再多也不会更快，但会让 Tk 主线程饿死

    def __init__(self, host="127.0.0.1", port=GdbNx.GDB_PORT, timeout=8.0):
        GdbNx.__init__(self, host, port, timeout)
        self.main_size = 0
        self.last_dump_note = ""
        self.last_search_note = ""
        self.host_base = 0
        self.guest_size = 1 << 39
        self.hproc = None
        self.pid_host = 0
        self.proc_name = ""
        self._code = []
        try:
            self._open_mirror()
        except NxError:
            try:
                self.sock.close()
            except OSError:
                pass
            raise

    # ---------- 镜像
    def _open_mirror(self):
        text = self.monitor("get fastmem") or self.monitor("fastmem")
        m = re.search(r"(?:0x)?([0-9A-Fa-f]{6,})\s*-\s*(?:0x)?([0-9A-Fa-f]{6,})", text)
        if not m:
            raise NxError("模拟器不支持 fastmem（拿不到内存镜像地址）：\n%s"
                          % (text.strip()[:200] or "没有回包"))
        self.host_base = int(m.group(1), 16)
        self.guest_size = int(m.group(2), 16) - self.host_base
        pid, exe = find_process(*self.PROC_NAMES)
        if not pid:
            raise NxError("找不到模拟器进程（%s）—— 直读需要打开模拟器的进程"
                          % " / ".join(self.PROC_NAMES[:3]))
        h = k32.OpenProcess(0x0400 | 0x0010 | 0x0020 | 0x0008, False, pid)
        if not h:
            raise NxError("OpenProcess(%s, pid=%d) 失败：%d\n\n"
                          "如果模拟器以管理员运行，这个工具也要用管理员运行"
                          % (exe, pid, ctypes.get_last_error()))
        self.hproc, self.pid_host, self.proc_name = h, pid, exe

    def _readable_runs(self, addr, size):
        """[addr, addr+size) 里镜像真正能读的区间。

        Lichii 的镜像是一大片稀疏映射：一个 32 MB 整块 RPM 会失败（里面有不可读页），
        以前的搜索就把整块丢掉（目标地址就这么丢的）；按可读段分开读又只有 1 MB/s 的
        1/30……实测按段读 1.3 GB/s。
        """
        out = []
        hb = self.host_base
        p = hb + addr                    # 全程用宿主地址算，最后再换算回 guest
        end = p + size
        while p < end:
            mbi = MEMORY_BASIC()
            got = k32.VirtualQueryEx(self.hproc, ctypes.c_void_p(p),
                                     ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not got:                    # 查不了就整段交给 RPM / GDB 兜底
                out.append([p - hb, end - hb])
                break
            base = mbi.BaseAddress or 0
            b = max(base, p)
            e = min(base + mbi.RegionSize, end)
            if e <= p:
                out.append([p - hb, end - hb])
                break
            prot = mbi.Protect & 0xFF
            if (mbi.State == MEM_COMMIT and not (mbi.Protect & PAGE_GUARD)
                    and prot in READABLE_PROTECTS):
                gb, ge = b - hb, e - hb
                if out and out[-1][1] == gb and len(out[-1]) == 2:
                    out[-1][1] = ge        # 连着就并起来，少调几次 RPM
                else:
                    out.append([gb, ge])
            p = e
        return [(a, b) for a, b in out if b > a]

    def _rpm(self, addr, n):
        if not self.hproc or n <= 0 or addr < 0 or addr + n > self.guest_size:
            return None
        # 每个线程一份可复用缓冲：避免每次 32 MB 重新分配 + 清零
        tls = getattr(self, "_tls", None)
        if tls is None:
            tls = self._tls = threading.local()
        buf = getattr(tls, "buf", None)
        if buf is None or len(buf) < n:
            buf = ctypes.create_string_buffer(max(n, 0x400000))
            tls.buf = buf
        got = ctypes.c_size_t()
        ok = k32.ReadProcessMemory(self.hproc, ctypes.c_void_p(self.host_base + addr),
                                   buf, n, ctypes.byref(got))
        if not ok or got.value != n:
            return None
        # 只拷 n 字节：buf.raw 会把整个缓冲（最小 4 MB）复制一遍，
        # 读 4 字节也拷 4 MB——再次筛选 2 万个地址就是 80 GB 的拷贝。
        return ctypes.string_at(ctypes.addressof(buf), n)

    def _rpm_into(self, addr, n, buf, off=0):
        """直接读进 buf[off:off+n]，不再先 string_at 拷一份（快照 6.9 GB 就少拷 6.9 GB）。

        成功返回 True；读不到 / 参数不合法返回 False，调用方自己二分。
        """
        if not self.hproc or n <= 0 or addr < 0 or addr + n > self.guest_size:
            return False
        try:
            arr = (ctypes.c_char * n).from_buffer(buf, off)
        except (TypeError, ValueError):
            return False
        got = ctypes.c_size_t()
        ok = k32.ReadProcessMemory(self.hproc, ctypes.c_void_p(self.host_base + addr),
                                   arr, n, ctypes.byref(got))
        del arr
        return bool(ok) and got.value == n

    def _read_range(self, addr, n):
        """先整块 RPM；失败就二分——已提交的部分照样快读，只有真读不到的 64 KB 块才走 GDB。

        实测堆里有 192 MB 属于「镜像只提交了一部分」的段（段里有 26% 的页没映射），
        整块失败就整块退 GDB 的话，这 192 MB 会拖掉 6 秒多。
        结果直接填进一个 bytearray，不再一层层 a + b 复制（那样会多拷好几倍）。
        """
        out = bytearray(n)
        if not self._fill_range(addr, n, out, 0):
            return None
        return bytes(out)

    def _fill_range(self, addr, n, out, off):
        data = self._rpm(addr, n)
        if data is not None:
            out[off:off + n] = data
            return True
        if n <= 0x10000:
            d, err = GdbNx.read(self, addr, n)
            if err or len(d) != n:
                return False
            out[off:off + n] = d
            return True
        half = n // 2
        if not self._fill_range(addr, half, out, off):
            return False
        return self._fill_range(addr + half, n - half, out, off + half)

    def read(self, addr, size, strict=False):
        if size <= self.CHUNK * 4:              # 常见情况：一次就完，不额外拷贝
            data = self._read_range(addr, size)
            if data is not None:
                return data, 0
            if getattr(self, "watch_running", False):
                return b"", 1        # 观察中别去抢 GDB 的包，不然两边的包会串
            d, err = GdbNx.read(self, addr, size, strict)
            return d, err
        out = bytearray()
        while len(out) < size:
            n = min(self.CHUNK * 4, size - len(out))
            data = self._read_range(addr + len(out), n)
            if data is None:
                return bytes(out), 1
            out += data
        return bytes(out), 0

    def _in_code(self, addr, size):
        for a, b in self._code:
            if addr < b and a < addr + size:
                return True
        return False

    def write(self, addr, data):
        data = bytes(data)
        if not self.hproc or self._in_code(addr, len(data)):
            return GdbNx.write(self, addr, data)    # 代码：必须走 GDB，否则翻译缓存不刷新
        off = 0
        while off < len(data):
            part = data[off:off + 0x400000]
            buf = ctypes.create_string_buffer(part, len(part))
            wrote = ctypes.c_size_t()
            ok = k32.WriteProcessMemory(self.hproc,
                                        ctypes.c_void_p(self.host_base + addr + off),
                                        buf, len(part), ctypes.byref(wrote))
            if not ok or wrote.value != len(part):
                return GdbNx.write(self, addr + off, data[off:])
            off += len(part)
        return 0

    def poke(self, addr, value, size):
        fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]
        self.write(addr, struct.pack(fmt, value & ((1 << (size * 8)) - 1)))
        return 0

    def read_spans(self, addrs, size, window=0x1000, progress=None):
        out = {}
        groups = _span_groups(addrs, size, window)
        for n, (lo, items) in enumerate(groups, 1):
            span = items[-1] + size - lo
            data = self._rpm(lo, span)
            if data is None:
                for a in items:
                    out[a] = self._rpm(a, size)
            else:
                for a in items:
                    off = a - lo
                    out[a] = data[off:off + size] if off + size <= len(data) else None
            if progress:
                progress(n, len(groups))
        return out

    def prepare(self, resume=True, note=None):
        pid, regs = GdbNx.prepare(self, resume=resume, note=note)
        # 刚放行的游戏还在加载（着色器等），映射会一段段多出来，
        # 这里等到连续几次数量不变再用，免得用户还得重连一次才看到全部映射
        last, stable = -1, 0
        end = time.time() + 12.0
        while time.time() < end:
            regs = self.all_regions(refresh=True)
            if len(regs) == last:
                stable += 1
                if stable >= 3:
                    break
            else:
                stable, last = 0, len(regs)
            if note:
                note("等待游戏加载完…（映射 %d 段）" % len(regs))
            time.sleep(0.6)
        self._code = [(r.addr, r.end) for r in regs if r.perm & 4]
        m = self.main_addr
        nxt = [r.addr for r in regs if r.addr > m and (r.perm & 4)]
        if nxt:                       # 下一个可执行段 = 别的模块，main 到此为止
            self.main_size = min(nxt) - m
        else:
            end = m
            for r in regs:
                if r.addr <= end < r.end:
                    end = max(end, r.end)
            self.main_size = max(0, end - m)
        self.diag.append("直读镜像 0x%X（%s pid %d）"
                         % (self.host_base, self.proc_name, self.pid_host))
        self._ensure_running()      # 上面又枚举了好几轮映射，最后再放行一次
        return pid, regs

    def close(self):
        try:
            if self.hproc:
                k32.CloseHandle(self.hproc)
        except OSError:
            pass
        self.hproc = None
        GdbNx.close(self)

    # ---------- 指针对（和 GDB 后端共用 scan_ptr_ranges，只是读得快）
    def dump_ptr(self, on_block=None, progress=None, stop=None):
        regs = sorted(self.all_regions(), key=lambda r: r.addr)
        mlo, mhi = self.main_addr, self.main_addr + self.main_size
        hlo, hhi = self.heap_addr, self.heap_end
        mlo, mhi, hlo, hhi, total, rc, note = scan_ptr_ranges(
            self._read_fast, regs, mlo, mhi, hlo, hhi, on_block, progress, stop)
        self.last_dump_note = note
        return mlo, mhi, hlo, hhi, total, rc

    def _read_fast(self, addr, n):
        """指针 dump 专用读：只走 RPM，读不到就二分跳过，绝不用 GDB。

        以前用 self.read()，32 MB 块里有个洞就二分到 64 KB 再退 GDB，
        实测 6.9 GB 花了 74 秒（93 MB/s）；改成只走直读后能到 GB/s 级。
        """
        d = self._rpm(addr, n)
        if d is not None:
            return d, 0
        out = bytearray(n)
        self._fill_rpm(addr, n, out, 0)
        return bytes(out), 0

    def _fill_rpm(self, addr, n, out, off):
        """RPM 往 out[off:] 里填；读不到的页留 0。

        切点按页对齐：不然「只是碰到洞」的那一块会把前面的合法字节一起丢。
        """
        if self._rpm_into(addr, n, out, off):
            return True
        if n <= 0x1000:
            return False
        half = (n // 2) & ~0xFFF
        if half < 0x1000:
            half = 0x1000
        a = self._fill_rpm(addr, half, out, off)
        b = self._fill_rpm(addr + half, n - half, out, off + half)
        return a or b

    # ---------- 值搜索（本地扫，字节级 find / 前缀正则）
    @staticmethod
    def _match(v, cond, value, value2):
        if cond == C_EQ:
            return v == value
        if cond == C_NE:
            return v != value
        if cond == C_GT:
            return v > value
        if cond == C_GE:
            return v >= value
        if cond == C_LT:
            return v < value
        if cond == C_LE:
            return v <= value
        return min(value, value2) <= v <= max(value, value2)

    @staticmethod
    def _range_re(size, lo, hi):
        """[lo, hi] 的候选前缀正则（小端）+ 槽内偏移；太宽就返回 None（慢慢扫）。"""
        if hi < lo:
            return None, 0
        k = None
        for i in range(size - 1, -1, -1):
            if ((lo >> (8 * i)) & 0xFF) != ((hi >> (8 * i)) & 0xFF):
                k = i
                break
        if k is None:                      # 就一个值
            return re.compile(re.escape(pack(lo, size))), 0
        a = (lo >> (8 * k)) & 0xFF
        b = (hi >> (8 * k)) & 0xFF
        if b - a > 63 or size - k < 2:
            return None, 0
        head = b"(?:" + b"|".join(re.escape(bytes([x])) for x in range(a, b + 1)) + b")"
        top = bytes((lo >> (8 * i)) & 0xFF for i in range(k + 1, size))
        return re.compile(head + re.escape(top)), k

    def search_first(self, size, value, cond, value2=None, fkind=False,
                     stop=None, progress=None, align=True, windows=None):
        if windows is None:
            regs = [r for r in self.all_regions()
                    if r.readable and (r.perm & 3) == 3]
            windows = merge_ranges([(r.addr, r.end) for r in regs])
        total = sum(b - a for a, b in windows)
        step = size if align else 1
        rx = span = None
        if cond in (C_BTW, C_GT, C_GE, C_LT, C_LE) and not fkind:
            top = (1 << (8 * size)) - 1
            if cond == C_BTW:
                lo, hi = min(value, value2), max(value, value2)
            elif cond == C_GT:
                lo, hi = value + 1, top
            elif cond == C_GE:
                lo, hi = value, top
            elif cond == C_LT:
                lo, hi = 0, value - 1
            else:
                lo, hi = 0, value
            lo, hi = max(0, lo), min(top, hi)
            if hi < lo:
                self.last_search_note = "范围为空"
                return array("Q"), bytearray()
            rx, span = self._range_re(size, lo, hi)
        elif cond in (C_BTW, C_GT, C_GE, C_LT, C_LE):
            raise NxError("模拟器直读下浮点只支持「等于」（其他条件请先等于再「再次筛选」）")
        if cond == C_NE:
            rx = None                       # 不等于：只能逐槽
        slow = rx is None and cond != C_EQ
        # 全零块能不能跳过，跟着条件走
        if cond == C_EQ:
            skip_zero = value != 0
        elif cond == C_NE:
            skip_zero = value == 0
        elif cond == C_GT:
            skip_zero = value >= 0
        elif cond == C_GE:
            skip_zero = value > 0
        elif cond == C_LT:
            skip_zero = value <= 0
        elif cond == C_LE:
            skip_zero = False
        else:                                  # 介于
            skip_zero = min(value, value2) > 0
        hits, raw = array("Q"), bytearray()
        done = 0
        t0 = time.time()
        cap = int(mem_avail() * MEM_RESERVE)    # 0 = 拿不到内存信息，不限制
        needle = pack_val(value, size, fkind)
        if self.WORKERS > 1 and self.hproc and total > (128 << 20):
            return self._search_threads(windows, size, step, cond, value, value2,
                                        fkind, needle, rx, span, skip_zero,
                                        stop, progress)
        for a, b in windows:
            addr = a
            while addr < b:
                if stop and stop():
                    break
                n = min(self.CHUNK, b - addr)
                for ra, rb in self._readable_runs(addr, n):
                    if stop and stop():
                        break
                    self._scan_run(ra, rb - ra, size, step, cond, value, value2,
                                   fkind, needle, rx, span, skip_zero, hits, raw)
                    done += rb - ra
                    if cap and len(hits) * (8 + size) > cap:
                        raise NxError(
                            "候选太多（%s 条，约 %s），已接近可用内存（%s）上限。\n"
                            "请缩小范围，或用「未知初始值」再筛。"
                            % (fmt_n(len(hits)), mb(len(hits) * (8 + size)), mb(cap)))
                    if progress:
                        progress(done, max(total, 1), len(hits))
                addr += n
            if stop and stop():
                break
        sec = time.time() - t0
        note = "扫了 %.0f MB，%.1f 秒" % (done / 1048576.0, sec)
        self.last_search_note = note + ("（这个条件没法预筛）" if slow else "")
        return hits, raw

    def _search_threads(self, windows, size, step, cond, value, value2, fkind,
                        needle, rx, span, skip_zero, stop, progress):
        """把窗口切成很多段，多个线程各自 RPM + 扫描；RPM 放大 GIL，所以能真并行。"""
        runs = []
        for a, b in windows:
            addr = a
            while addr < b:
                k = min(self.CHUNK, b - addr)
                runs.extend(self._readable_runs(addr, k))
                addr += k
        buckets = [[] for _ in range(self.WORKERS)]
        load = [0] * self.WORKERS
        for ra, rb in sorted(runs, key=lambda r: r[1] - r[0], reverse=True):
            i = load.index(min(load))       # 大的先放，尽量均衡
            buckets[i].append((ra, rb))
            load[i] += rb - ra
        total = sum(load)
        state = {"lock": threading.Lock(), "done": 0, "hits": 0}
        results = [None] * self.WORKERS
        errors = [None] * self.WORKERS          # 子线程里的异常要传回主线程，不能静默吞掉
        t0 = time.time()
        cap = int(mem_avail() * MEM_RESERVE)    # 0 = 拿不到内存信息，不限制

        def worker(idx):
            try:
                hits, raw = array("Q"), bytearray()
                for ra, rb in buckets[idx]:
                    if stop and stop():
                        break
                    ln = rb - ra
                    before = len(hits)
                    self._scan_run(ra, ln, size, step, cond, value, value2,
                                   fkind, needle, rx, span, skip_zero, hits, raw)
                    with state["lock"]:
                        state["hits"] += len(hits) - before
                    with state["lock"]:
                        state["done"] += ln
                        d, hh = state["done"], state["hits"]
                    if cap and hh * (8 + size) > cap:
                        raise NxError(
                            "候选太多（%s 条，约 %s），已接近可用内存（%s）上限。\n"
                            "请缩小范围，或用「未知初始值」再筛。"
                            % (fmt_n(hh), mb(hh * (8 + size)), mb(cap)))
                    time.sleep(0)      # 让出 GIL：不然 Tk 主线程几十秒拿不到锁（未响应）
                    if progress:
                        progress(d, total, hh)
                results[idx] = (hits, raw)
            except BaseException as e:          # noqa: BLE001
                errors[idx] = e

        ths = [threading.Thread(target=worker, args=(i,), daemon=True)
               for i in range(self.WORKERS)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        for e in errors:                       # 任何一个线程挂了都要让上层知道
            if e is not None:
                raise e

        hits, raw = array("Q"), bytearray()
        # 各线程结果按顺序拼回去（和以前一样：分块是按负载分的，不保证全局地址有序）
        for r in results:
            if r:
                hits.extend(r[0])
                raw.extend(r[1])
        sec = time.time() - t0
        note = "扫了 %.0f MB，%.1f 秒（%d 线程）" % (total / 1048576.0, sec, self.WORKERS)
        self.last_search_note = note
        return hits, raw

    def _split_readable(self, addr, n, out):
        """RPM 整块读不了：二分到 64 KB，能读的收下，读不到的丢掉。

        搜索用不到这部分数据，没必要退回 GDB（GDB 读 0.1 GB 要 35 秒）。
        """
        d = self._rpm(addr, n)
        if d is not None:
            out.append((addr, d))
            return
        if n <= 0x10000:
            return
        half = n // 2
        self._split_readable(addr, half, out)
        self._split_readable(addr + half, n - half, out)

    def _scan_run(self, addr, ln, size, step, cond, value, value2, fkind,
                  needle, rx, span, skip_zero, hits, raw):
        """读一段并扫；里面有不可读页就二分跳过。"""
        data = self._rpm(addr, ln)
        if data is not None:
            if skip_zero and cond != C_EQ and data.count(0) == len(data):
                return
            self._scan_buf(data, addr, size, step, cond, value, value2,
                           fkind, needle, rx, span, skip_zero, hits, raw)
            return
        pieces = []
        self._split_readable(addr, ln, pieces)
        for pa, piece in pieces:
            if skip_zero and cond != C_EQ and piece.count(0) == len(piece):
                continue
            self._scan_buf(piece, pa, size, step, cond, value, value2,
                           fkind, needle, rx, span, skip_zero, hits, raw)

    def _scan_buf(self, data, base, size, step, cond, value, value2, fkind,
                  needle, rx, span, skip_zero, hits, raw_buf):
        """扫一段连续内存：命中地址进 hits（array），原始值字节按同顺序进 raw_buf。

        不再有候选上限：每个地址都有可能就是目标，截断会丢结果。
        """
        # 命中处理是每条一次 Python 记账：把用得上的东西都提到循环外
        hadd = hits.append
        rext = raw_buf.extend
        match = self._match
        if fkind:
            uf = struct.Struct("<f" if size == 4 else "<d").unpack
        else:
            uf = struct.Struct({1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[size]).unpack
        if cond == C_EQ:
            if skip_zero and data.count(0) == len(data):
                return                         # 找非 0 值：整块全 0 直接跳
            # 相等：bytes.find 内部同样走 memchr；命中很密时比 re.search 快 ~1.6 倍
            pos = 0
            find = data.find
            while True:
                i = find(needle, pos)
                if i < 0:
                    break
                pos = i + 1
                if (base + i) % step:
                    continue
                hadd(base + i)
                rext(data[i:i + size])
            return
        SUB = 0x400000
        for off0 in range(0, len(data), SUB):
            part = data[off0:off0 + SUB]
            pbase = base + off0
            if skip_zero and len(part) >= 8 and part.count(0) == len(part):
                continue
            if rx is not None:
                # 用 search 逐位推进（允许重叠）：
                # finditer 是不重叠的，先命中的非槽对齐位置会把后面对齐的槽吞掉，
                # 表现就是「介于」莫名其妙少了结果
                pos = 0
                ln = len(part)
                while True:
                    m = rx.search(part, pos)
                    if m is None:
                        break
                    pos = m.start() + 1
                    off = m.start() - span
                    if off < 0 or off + size > ln or (pbase + off) % step:
                        continue
                    one = part[off:off + size]
                    if match(uf(one)[0], cond, value, value2):
                        hadd(pbase + off)
                        rext(one)
            else:
                top = max(0, len(part) - size + 1)
                for off in range((-pbase) % step, top, step):
                    one = part[off:off + size]
                    if match(uf(one)[0], cond, value, value2):
                        hadd(pbase + off)
                        rext(one)


# ====================================================================== 搜索


# ====================================================================== 搜索
def iter_blocks(n, a, b, stop=None, skip=None):
    """按块读 [a, b)：正常 1 MB 一块，碰到读不到的页就降到 4 KB 摸清楚再跳过。

    yield (地址, 数据)，保证数据一定是从该地址开始的连续有效字节，
    而且整条字节流不会因为失败而错位（read() 已经把收尾 Result 吃干净了）。
    skip(addr, n) 返回 True 就整块跳过不读（位图里没有命中的段）。
    """
    addr = a
    chunk = READ_CHUNK
    while addr < b:
        if stop and stop():
            return
        k = min(chunk, b - addr)
        if skip is not None and skip(addr, k):
            addr += k
            chunk = READ_CHUNK
            continue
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


def iter_blocks_prefetch(n, a, b, stop=None, skip=None, depth=2):
    """和 iter_blocks 一样，但下一块在后台先读好，读和算重叠。

    实机的瓶颈是「等网络」，单线程是「读完再算」，加起来白等；
    这里用一条读线程 + 长度为 depth 的队列，把总时间压到 max(读, 算)。
    """
    q = queue.Queue(maxsize=max(1, depth))
    dead = threading.Event()

    def worker():
        try:
            for item in iter_blocks(n, a, b, lambda: dead.is_set() or (stop and stop()),
                                    skip):
                if dead.is_set():
                    return
                q.put(item)
        except Exception:               # noqa: BLE001  读线程的异常交给主线程重读
            pass
        finally:
            try:
                q.put(None, timeout=1.0)
            except Exception:           # noqa: BLE001
                pass

    th = threading.Thread(target=worker, daemon=True)
    th.start()
    try:
        while True:
            item = q.get()
            if item is None:
                break
            yield item
    finally:
        dead.set()
        while th.is_alive():
            try:
                q.get(timeout=0.05)
            except queue.Empty:
                pass


_TAB_B = {}


def _btab(kind, x):
    key = (kind, x)
    t = _TAB_B.get(key)
    if t is None:
        if kind == "lt":
            t = bytes(1 if v < x else 0 for v in range(256))
        elif kind == "le":
            t = bytes(1 if v <= x else 0 for v in range(256))
        elif kind == "gt":
            t = bytes(1 if v > x else 0 for v in range(256))
        elif kind == "ge":
            t = bytes(1 if v >= x else 0 for v in range(256))
        elif kind == "eq":
            t = bytes(1 if v == x else 0 for v in range(256))
        else:
            t = bytes(0 if v == x else 1 for v in range(256))
        if len(_TAB_B) > 96:
            _TAB_B.clear()
        _TAB_B[key] = t
    return t


def _band(a, b):
    if a is b or a == b:
        return a
    if not any(a) or not any(b):
        return b"\x00" * len(a)
    return (int.from_bytes(a, "little")
            & int.from_bytes(b, "little")).to_bytes(len(a), "little")


def _bor(a, b):
    if a is b or a == b:
        return a
    if not any(a):
        return b
    if not any(b):
        return a
    return (int.from_bytes(a, "little")
            | int.from_bytes(b, "little")).to_bytes(len(a), "little")


def mask2(data, cond, value, value2=None):
    """2 字节类型：拆高低字节用 translate 判定再组合，比 snap_mask 快 10 倍以上。

    小端 u16 = lo + 256 × hi；比较时先比 hi，hi 相等再比 lo。
    """
    n = len(data) // 2
    if n <= 0:
        return b""
    hi = data[1:2 * n:2]
    lo = data[0:2 * n:2]
    if cond == C_BTW:
        if value is None or value2 is None:
            return b"\x01" * n
        a1, b1 = (value, value2) if value <= value2 else (value2, value)
        if b1 < 0 or a1 > 65535:      # 整段在类型范围外：一条都不命中
            return b"\x00" * n
        a1 = max(0, a1)
        b1 = min(65535, b1)
        ge_a = _bor(hi.translate(_btab("gt", a1 >> 8)),
                    _band(hi.translate(_btab("eq", a1 >> 8)),
                          lo.translate(_btab("ge", a1 & 255))))
        le_b = _bor(hi.translate(_btab("lt", b1 >> 8)),
                    _band(hi.translate(_btab("eq", b1 >> 8)),
                          lo.translate(_btab("le", b1 & 255))))
        return _band(ge_a, le_b)
    x = value
    if x is None:
        return b"\x01" * n
    if x < 0:
        return b"\x01" * n if cond in (C_GT, C_GE, C_NE) else b"\x00" * n
    if x > 65535:
        return b"\x01" * n if cond in (C_LT, C_LE, C_NE) else b"\x00" * n
    xh, xl = x >> 8, x & 255
    if cond == C_EQ:
        return _band(hi.translate(_btab("eq", xh)), lo.translate(_btab("eq", xl)))
    if cond == C_NE:
        return _bor(hi.translate(_btab("ne", xh)), lo.translate(_btab("ne", xl)))
    if cond == C_GT:
        return _bor(hi.translate(_btab("gt", xh)),
                    _band(hi.translate(_btab("eq", xh)),
                          lo.translate(_btab("gt", xl))))
    if cond == C_GE:
        return _bor(hi.translate(_btab("gt", xh)),
                    _band(hi.translate(_btab("eq", xh)),
                          lo.translate(_btab("ge", xl))))
    if cond == C_LT:
        return _bor(hi.translate(_btab("lt", xh)),
                    _band(hi.translate(_btab("eq", xh)),
                          lo.translate(_btab("lt", xl))))
    if cond == C_LE:
        return _bor(hi.translate(_btab("lt", xh)),
                    _band(hi.translate(_btab("eq", xh)),
                          lo.translate(_btab("le", xl))))
    return b"\x01" * n


def _cmp_mask(planes, size, kind, x):
    """按字节从高到低逐层比较，返回每槽 1 字节的掩码。"""
    n = len(planes[0])
    r = None
    m = None
    for k in range(size - 1, -1, -1):
        xk = (x >> (8 * k)) & 0xFF
        if kind in ("lt", "le"):
            part = planes[k].translate(_btab("lt", xk))
        else:
            part = planes[k].translate(_btab("gt", xk))
        if m is not None:
            part = _band(m, part)
        r = part if r is None else _bor(r, part)
        e = planes[k].translate(_btab("eq", xk))
        m = e if m is None else _band(m, e)
        if not any(m):           # 高位已经全不等：低位再比也不会命中
            break
    res = r if r is not None else b"\x00" * n
    if kind in ("le", "ge"):    # 小于等于 / 大于等于：相等也算
        res = _bor(res, m if m is not None else b"\x01" * n)
    return res


def mask_n(data, size, cond, value, value2=None):
    """4 / 8 字节：拆成字节平面逐层比较（translate + 字节级与/或）。

    小端数比较 = 从高字节往下看：某一位更小/更大就定输赢，相等才看下一位。
    """
    n = len(data) // size
    if n <= 0:
        return b""
    planes = [data[k:size * n:size] for k in range(size)]
    lim = 1 << (8 * size)
    if cond == C_BTW:
        if value is None or value2 is None:
            return b"\x01" * n
        a1, b1 = (value, value2) if value <= value2 else (value2, value)
        if b1 < 0 or a1 >= lim:       # 整段在类型范围外
            return b"\x00" * n
        a1 = max(0, a1)
        b1 = min(lim - 1, b1)
        return _band(_cmp_mask(planes, size, "ge", a1),
                     _cmp_mask(planes, size, "le", b1))
    x = value
    if x is None:
        return b"\x01" * n
    if x < 0:
        return b"\x01" * n if cond in (C_GT, C_GE, C_NE) else b"\x00" * n
    if x >= lim:
        return b"\x01" * n if cond in (C_LT, C_LE, C_NE) else b"\x00" * n
    if cond == C_EQ:
        res = planes[0].translate(_btab("eq", x & 0xFF))
        for k in range(1, size):
            res = _band(res, planes[k].translate(_btab("eq", (x >> (8 * k)) & 0xFF)))
        return res
    if cond == C_NE:
        res = planes[0].translate(_btab("ne", x & 0xFF))
        for k in range(1, size):
            res = _bor(res, planes[k].translate(_btab("ne", (x >> (8 * k)) & 0xFF)))
        return res
    if cond == C_LT:
        return _cmp_mask(planes, size, "lt", x)
    if cond == C_LE:
        return _cmp_mask(planes, size, "le", x)
    if cond == C_GT:
        return _cmp_mask(planes, size, "gt", x)
    if cond == C_GE:
        return _cmp_mask(planes, size, "ge", x)
    return b"\x01" * n


_MASK1_KIND = {C_EQ: "eq", C_NE: "ne", C_GT: "gt", C_GE: "ge",
               C_LT: "lt", C_LE: "le"}


def mask1(data, cond, value, value2=None):
    """1 字节类型：用 bytes.translate 做逐字节判定（C 级，比 snap_mask 快几十倍）。"""
    n = len(data)
    if cond == C_BTW:
        if value is None or value2 is None:
            return b"\x01" * n
        lo, hi = (value, value2) if value <= value2 else (value2, value)
        if hi < 0 or lo > 255:
            return b"\x00" * n
        lo, hi = max(0, lo), min(255, hi)
        return _band(data.translate(_btab("ge", lo)), data.translate(_btab("le", hi)))
    if value is None:
        return b"\x01" * n
    if value < 0:
        return b"\x01" * n if cond in (C_GT, C_GE, C_NE) else b"\x00" * n
    if value > 255:
        return b"\x01" * n if cond in (C_LT, C_LE, C_NE) else b"\x00" * n
    return data.translate(_btab(_MASK1_KIND[cond], value))


def cut_segs(n, windows):
    """把用户选的范围切成「段内」的小段：读的时候永不跨段（跨段整次失败）。"""
    try:
        rl = sorted((r.addr, r.end) for r in n.all_regions() if r.readable)
    except (NxError, OSError, AttributeError):
        rl = None
    if not rl:
        return list(windows)
    out = []
    for a, b in windows:
        for ra, rb in rl:
            lo, hi = max(a, ra), min(b, rb)
            if hi > lo:
                out.append((lo, hi))
    return out


def _project(n, segs, size, step, cond, value, value2, fkind, sample=8 << 20):
    """抽 8 MB 估算命中量：决定一开始就走位图，还是先攒地址数组。

    不抽样的话，命中上亿时会先把 2000 万条存进数组再转位图，光转换就要 20 多秒。
    """
    if not segs:
        return 0
    total = sum(b - a for a, b in segs)
    a0, b0 = max(segs, key=lambda s: s[1] - s[0])
    span = b0 - a0
    if span < 0x100000:
        return total // max(1, step)        # 太小样本不准，按最坏算
    k = min(sample, span)
    start = a0 + ((span - k) // 2 // step) * step
    try:
        data, err = n.read(start, k)
    except (NxError, OSError):
        return 0
    if not data or len(data) < size:
        return 0
    needle = pack_val(value, size, fkind) if cond == C_EQ else None
    hits = sum(r[1] for r in block_runs(data, start, size, step, cond,
                                        value, value2, fkind, needle))
    return int(hits * (total / float(len(data))))


def search(n, windows, size, value, cond=C_EQ, value2=None, align=True,
           progress=None, stop=None, fkind=False, dense=BIT_DENSE):
    needle = pack_val(value, size, fkind) if cond in (C_EQ, C_BTW) else None
    hits = array("Q")
    raw = bytearray()
    hadd = hits.append
    rext = raw.extend
    # 实机一次 READ 跨段会整段失败（服务端 rm 到边界就 break），
    # 之后只能 4 KB 一块地试，实测能把 8 MB 拖成 70 秒。
    # 所以先按映射表把窗口切成「段内」的小段，读的时候永不跨段。
    segs = cut_segs(n, windows)
    total = sum(b - a for a, b in segs)
    done = 0
    step = size if align else 1
    cap = int(mem_avail() * MEM_RESERVE)        # 0 = 拿不到内存信息，不限制

    # 稠密模式：命中太多时改存位图（1 bit/槽），地址一个都不存
    slot_segs = []
    pref = array("Q")
    seg_pref = []                 # 与 segs 一一对应：这一段的全局起始槽号
    if dense:
        acc = 0
        for a, b in segs:
            k = (b - a - size) // step + 1 if b - a >= size else 0
            if k > 0:
                seg_pref.append(acc)
                pref.append(acc)
                slot_segs.append((a, k))
                acc += k
            else:
                seg_pref.append(0)
        if acc < dense:              # 整个范围都没这么多槽，不用切
            dense = 0
    bm = None
    n_hit = 0
    if dense and slot_segs:
        # 先抽样：命中会很多的话，直接从位图开始，不建那个上亿条的地址数组
        try:
            proj = _project(n, segs, size, step, cond, value, value2, fkind)
        except (NxError, OSError):
            proj = 0
        if proj >= dense:
            bm = BitHits(slot_segs, step)
            n_hit = 0

    def to_bitmap():
        """把已经攒下的地址换算成位图（按段指针顺序走，不二分）。"""
        mem_guard((acc + 7) // 8, "位图结果")
        bh = BitHits(slot_segs, step, n=len(hits))
        k = 0
        ns = len(slot_segs)
        run_s = -1
        run_n = 0
        for a0 in hits:
            while k < ns and a0 >= slot_segs[k][0] + slot_segs[k][1] * step:
                k += 1
            if k >= ns:
                bh.extra.append(a0)
                continue
            base, cnt = slot_segs[k]
            d = a0 - base
            if d < 0 or d % step:
                bh.extra.append(a0)
                continue
            s = pref[k] + d // step
            if s >= bh.total:
                bh.extra.append(a0)
            elif (bh.bits[s >> 3] >> (s & 7)) & 1:
                continue                 # 重复的不重复计
            elif run_s >= 0 and s == run_s + run_n:
                run_n += 1
            else:
                if run_n:
                    bh.set_slot_range(run_s, run_n)
                run_s, run_n = s, 1
        if run_n:
            bh.set_slot_range(run_s, run_n)
        return bh

    for k, (a, b) in enumerate(segs):
        for addr, data in iter_blocks_prefetch(n, a, b, stop):
            if bm is None:
                def emit(s, nn, addr=addr, data=data):
                    a0 = addr + s * step
                    if nn == 1:
                        hadd(a0)
                        rext(data[s * step:s * step + size])
                    else:
                        hits.extend(array("Q", range(a0, addr + (s + nn) * step, step)))
                        if step == size:
                            rext(data[s * size:(s + nn) * size])
                        else:
                            for j in range(s, s + nn):
                                rext(data[j * step:j * step + size])
            elif seg_pref and (addr - a) % step == 0:
                s0 = seg_pref[k] + (addr - a) // step

                def emit(s, nn, s0=s0):
                    nonlocal n_hit
                    bm.set_slot_range(s0 + s, nn)
                    n_hit += nn
            else:
                def emit(s, nn, addr=addr):
                    nonlocal n_hit
                    bm.set_addr_run(addr + s * step, nn)
                    n_hit += nn
            scan_runs(data, addr, size, step, cond, value, value2, fkind, needle, emit)

            done += len(data)
            if bm is None and dense and len(hits) >= dense:
                bm = to_bitmap()           # 命中太多：换成位图，地址数组释放
                n_hit = len(hits)
                hits = array("Q")
                raw = bytearray()
                hadd = hits.append
                rext = raw.extend
            if bm is None and cap and len(hits) * (8 + size) > cap:
                raise NxError(
                    "候选太多（%s 条，约 %s），已接近可用内存（%s）上限。\n"
                    "请缩小范围，或用「未知初始值」再筛。"
                    % (fmt_n(len(hits)), mb(len(hits) * (8 + size)), mb(cap)))
            if progress:
                progress(done, total, len(hits) if bm is None else n_hit)
    if bm is not None:
        bm._n = n_hit
        return bm, b""
    return hits, raw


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
    """末跳偏移上限 = 每跳上限（Breeze 的 ptrscan 只有一个 hexmaxoff）。

    以前这里是 range//0x20（下限 0x100），会让「从 main 进堆」那一跳被卡死，
    实测同一目标从 90 条掉到 2 条。现在统一返回 range。
    """
    return rng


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
                time.sleep(0)      # 让出 GIL：6M 条排序/建索引阶段界面也要能刷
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

    def expand(self, frontier, rng=PTR_RANGE, maxnode=PTR_MAXNODE,
               num=None, blocked=None):
        """把一层 frontier 展开一层，返回 (下一层节点, 新成链)。

        两种语义：
          * num=None  —— Breeze 的 ptrscan：不限制每个节点留几个候选，
                         只限制「这一层总共展开多少个节点」（hexmaxnodes）
          * num=N     —— PointerSearcher-SE 的 Offset Num：每个节点只留最近的 N 个源
        blocked 里的候选被手动删掉了。
        """
        mlo, mhi = self.main
        nxt, chains = [], []
        seen_next = set()
        full = False
        for q, offs, hist in frontier:
            if full:
                break
            got = self.window(q - rng, q)
            if not got:
                continue
            got.reverse()                      # 目标地址越大越近，偏移小的优先
            mains, rest = [], []
            for v, s in got:
                (mains if mlo <= s < mhi else rest).append((v, s))
            # 先处理落在 main 的源：它们能直接成链
            for v, s in mains:
                off = q - v
                if blocked and (q, off, s) in blocked:
                    continue
                if s == q or s in hist:
                    continue
                chains.append((s - mlo, (off,) + offs))
            keep = 0
            for v, s in rest:
                off = q - v
                if blocked and (q, off, s) in blocked:
                    continue
                if s == q or s in hist:
                    continue
                if s in seen_next:             # 按地址去重（一层里一个节点只展开一次）
                    continue
                seen_next.add(s)
                nxt.append((s, (off,) + offs, hist + (s,)))
                keep += 1
                if num is not None and keep >= num:      # 实机：每节点只留 N 个
                    break
                if len(nxt) >= maxnode:                  # 每层上限（hexmaxnodes）
                    full = True
                    break
        return nxt, chains

    def candidates(self, q, rng=PTR_RANGE, num=None, cap=800):
        """给分析窗用：列出某个节点的候选（按展开时的顺序），标记哪些会被保留。"""
        mlo, mhi = self.main
        got = self.window(q - rng, q)
        got.reverse()
        out, keep = [], 0
        for v, s in got:
            off = q - v
            is_main = mlo <= s < mhi
            if is_main:
                kept = True
            else:
                keep += 1
                kept = True if num is None else keep <= num
            out.append((q, off, s, is_main, kept))
            if len(out) >= cap:
                break
        return out

    def chains(self, target, depth=PTR_DEPTH, rng=PTR_RANGE,
               maxnode=PTR_MAXNODE, budget=PTR_BUDGET,
               limit=PTR_CHAINS, stop=None, progress=None, num=None):
        """从 target 反向跳回 main；返回 [(main 内偏移, (o1, o2, ...)), ...]。

        按层推进（BFS），先出现的链一定更短。参数与 Breeze 的
        `ptrscan <addr> <depth> <maxoff> <max> <seconds> <maxnodes>` 一一对应。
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
            nxt, found = self.expand(frontier, rng, maxnode, num)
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
            raise ValueError("不是 main+ 或 heap+ 开头的指针表达式：" + text)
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
        raise ValueError("这是 heap 的指针表达式，指针表里只放 main 的：" + text)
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

    支持静态写入类：0/4/5/6/7/9。ASM 钩子导出后就全是一串 04000000 写入，
    所以同样能跑；条件/循环/按键是 Atmosphere 虚拟机的运行时指令，这里不执行。
    """
    words, owner = [], []
    for li, raw in enumerate(lines, 1):
        for p in raw.split():
            words.append(int(p, 16))
            owner.append(li)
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
                raise ValueError("第 %d 行：指针在 0x%X 读不通" % (owner[i], at))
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
            raise ValueError("第 %d 行：类型 %X 是 Atmosphere 虚拟机指令（条件/循环/按键），"
                             "本工具只会算静态写入" % (owner[i], t))
    if not out:
        raise ValueError("这条金手指没有可写入的内容")
    return out


def _cheat_apply(n, lines, main, heap):
    """按当前内存算出每条写入，先存原值再写；中途失败会把已写的回滚。

    返回 (saved, writes)：saved 是去重后的原值（同一地址只存第一次读到的），
    writes 给调用方判断是不是代码补丁。
    """
    writes = cheat_writes(lines, n.read, main, heap)
    saved = []
    seen = set()
    for addr, size, _v in writes:
        if addr in seen:
            continue
        seen.add(addr)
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
        for addr, raw in reversed(saved):        # 把所有碰过的地址都还原（重复地址无害）
            try:
                n.write(addr, raw)
            except Exception:            # noqa: BLE001
                pass
        raise
    return saved, writes


def _cheat_restore(n, saved):
    """把记下的原值写回去（倒序，链式写入时更安全）。"""
    for addr, raw in reversed(saved or []):
        n.write(addr, raw)


def cheat_block(name, lines):
    """一条金手指的文本块（Atmosphere 的 [名称] + 代码行）。"""
    name = " ".join(str(name).split()).replace("[", "(").replace("]", ")")
    # 旧数据里可能多存了一行 [标题]：这里剔掉，否则导出会变成两个块
    body = [l for l in lines
            if not (l.strip().startswith("[") and l.strip().endswith("]"))]
    return "[%s]\n%s\n" % (name or "cheat", "\n".join(body))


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
                           "used": 0, "last": 0, "num": 0, "main": 0, "chains": []}
                    parts = line[6:].strip().split()
                    if len(parts) >= 2:
                        cur["stamp"] = parts[0] + " " + parts[1]
                    for kv in parts[2:]:
                        k, _, v = kv.partition("=")
                        if not v:
                            continue
                        try:
                            cur[k] = int(v, 16 if k in ("target", "range", "used", "last", "main") else 10)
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
            fp.write("# scan %s target=%X depth=%d range=%X last=%X num=%d main=%X count=%d used=%X\n"
                     % (s.get("stamp") or "", s.get("target", 0), s.get("depth", 0),
                        s.get("range", 0), s.get("last", 0), s.get("num", 0),
                        s.get("main", 0), len(s.get("chains") or []), s.get("used", 0)))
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


def place_at(win, x, y):
    """把窗口客户区左上角摆到 (x, y)：wm geometry 摆的是外框，差多少补多少。"""
    win.geometry("+%d+%d" % (x, y))
    if win.winfo_ismapped():
        dx = win.winfo_rootx() - x
        dy = win.winfo_rooty() - y
        if 0 <= dx <= 40 and 0 <= dy <= 80 and (dx or dy):
            win.geometry("+%d+%d" % (x - dx, y - dy))


class _StatusBar(ttk.Label):
    """状态栏：换 text 时自动把字色还给主题默认，只有显式给 foreground 才保留颜色。

    这样「已连接」能用页签色，而下一句普通消息不会跟着一直是粉色。
    """

    def config(self, cnf=None, **kw):
        if "text" in kw and "foreground" not in kw:
            kw["foreground"] = ""        # 空 = 交给主题（ttk 的默认字色）
        return super(_StatusBar, self).config(cnf, **kw)

    configure = config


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


_CHEAT_REGION = {0: "main", 1: "heap", 2: "Alias", 3: "Aslr", 4: "绝对地址"}
_CHEAT_CMP = {1: ">", 2: ">=", 3: "<", 4: "<=", 5: "==", 6: "!="}
_CHEAT_OP = {0: "+", 1: "-", 2: "×", 3: "<<", 4: ">>", 5: "&", 6: "|",
             7: "取反", 8: "^", 9: "="}
_CHEAT_KEY = {0x1: "A", 0x2: "B", 0x4: "X", 0x8: "Y", 0x10: "左摇杆按下",
              0x20: "右摇杆按下", 0x40: "L", 0x80: "R", 0x100: "ZL",
              0x200: "ZR", 0x400: "+", 0x800: "-", 0x1000: "左", 0x2000: "上",
              0x4000: "右", 0x8000: "下", 0x10000: "左摇杆←", 0x20000: "左摇杆↑",
              0x40000: "左摇杆→", 0x80000: "左摇杆↓", 0x100000: "右摇杆←",
              0x200000: "右摇杆↑", 0x400000: "右摇杆→", 0x800000: "右摇杆↓",
              0x1000000: "SL", 0x2000000: "SR"}
_CHEAT_SAVE = {0: "恢复寄存器", 1: "保存寄存器", 2: "清除已保存的值", 3: "寄存器清零"}
_CHEAT_OFFSET = {0: "无偏移", 1: "用偏移寄存器", 2: "固定偏移",
                 3: "区域基址 + 基址寄存器", 4: "区域基址 + 相对地址",
                 5: "区域基址 + 相对地址 + 偏移寄存器"}


def _cheat_keys(mask):
    out = [_CHEAT_KEY[b] for b in sorted(_CHEAT_KEY) if mask & b]
    return "+".join(out) if out else "0x%X" % mask


def explain_cheat_line(words, resolver=None, is_code=None, line_addr=None):
    """一行金手指代码 → 中文说明（Atmosphere 金手指虚拟机格式）。

    words：这一行的 8 位十六进制词（int）。
    resolver(内存类型, 偏移) → 绝对地址；连着机器时传进来。
    is_code(绝对地址) → 这个地址是不是代码段；是的话把写入值当指令反汇编。
    """
    if not words:
        return ""
    w = words[0]
    t = (w >> 28) & 0xF
    width = (w >> 24) & 0xF or 4
    m = (w >> 20) & 0xF
    r = (w >> 16) & 0xF
    a40 = ((w & 0xFF) << 32) | (words[1] if len(words) > 1 else 0)

    def abs_of(mm, off):
        if resolver is None:
            return None
        try:
            return resolver(mm, off)
        except Exception:                           # noqa: BLE001
            return None

    def where(mm, off):
        s2 = "%s+%X" % (_CHEAT_REGION.get(mm, "区域%d" % mm), off)
        a = abs_of(mm, off)
        if a:
            s2 += " = %X" % a
        return s2

    if t == 0x0:                                    # 静态写入
        val = words[2] if len(words) > 2 else 0
        if width == 8 and len(words) > 3:
            val = (words[2] << 32) | words[3]
        at = where(m, a40)
        if r:
            at += " + R%d" % r
        tip = ""
        a = abs_of(m, a40)
        if a and r == 0 and is_code is not None and width in (4, 8):
            try:
                if is_code(a):
                    lo = (val & 0xFFFFFFFF).to_bytes(4, "little")
                    tip = "，指令：" + disasm_one(lo).replace("0x", "")
                    if width == 8:
                        hi = ((val >> 32) & 0xFFFFFFFF).to_bytes(4, "little")
                        tip += " / " + disasm_one(hi).replace("0x", "")
            except Exception:                       # noqa: BLE001
                tip = ""
        return "写 %d 字节 [%s] ← %X%s" % (width, at, val, tip)

    if t == 0x1:                                    # 内存条件
        c = (w >> 16) & 0xF
        x = (w >> 12) & 0xF
        rr = (w >> 8) & 0xF
        val = words[2] if len(words) > 2 else 0
        at = where(m, a40)
        if x == 1:
            at += " + R%d" % rr
        return "如果 [%s] %s %X → 执行下面，否则跳到 20000000" % (
            at, _CHEAT_CMP.get(c, "条件%X" % c), val)

    if t == 0x2:                                    # 条件结束 / else
        return "否则 [else 分支]" if (w >> 24) & 0xF else "条件块结束"

    if t == 0x3:                                    # 循环
        sub = (w >> 24) & 0xF
        rr = (w >> 16) & 0xF
        if sub == 0:
            cnt = words[1] if len(words) > 1 else 0
            return "循环 %X 次 [计数器 R%d]" % (cnt, rr)
        return "循环结尾 [跳回 R%d 的循环开始]" % rr

    if t == 0x4:                                    # 寄存器 = 常数
        val = ((words[1] << 32) | words[2]) if len(words) > 2 else (
            words[1] if len(words) > 1 else 0)
        return "R%d = %X" % (r, val)

    if t == 0x5:                                    # 寄存器 = 内存值
        mode = (w >> 12) & 0xF
        if mode == 0:
            at = where(m, a40)
        elif mode == 1:
            at = "R%d+%X" % (r, a40)
        elif mode == 2:
            at = "R%d+%X" % ((w >> 8) & 0xF, a40)
        else:
            at = "%s+%X + R%d" % (_CHEAT_REGION.get(m, "区域%d" % m), a40,
                                  (w >> 8) & 0xF)
        if mode and line_addr:
            at += " = %X" % line_addr
        return "R%d = 读 %d 字节 [%s]" % (r, width, at)

    if t == 0x6:                                    # 写进寄存器指向的地址
        use = (w >> 8) & 0xF
        o = (w >> 4) & 0xF
        val = ((words[1] << 32) | words[2]) if len(words) > 2 else 0
        at = "R%d" % r + ("+R%d" % o if use else "")
        if line_addr:
            at += " = %X" % line_addr
        return "写 %d 字节 [%s] ← %X" % (width, at, val)

    if t == 0x7:                                    # 旧版寄存器运算
        c = (w >> 12) & 0xF
        val = words[1] if len(words) > 1 else 0
        return "R%d = R%d %s %X" % (r, r, _CHEAT_OP.get(c, "运算%d" % c), val)

    if t == 0x8:                                    # 按键条件
        return "如果按住 %s → 执行下面，否则跳到结束" % _cheat_keys(w & 0x0FFFFFFF)

    if t == 0x9:                                    # 寄存器运算
        op = (w >> 20) & 0xF
        s = (w >> 12) & 0xF
        imm = (w >> 8) & 0xF
        s2 = (w >> 4) & 0xF
        if imm:
            val = words[1] if len(words) > 1 else 0
            return "R%d = R%d %s %X" % (r, s, _CHEAT_OP.get(op, "运算%d" % op), val)
        return "R%d = R%d %s R%d" % (r, s, _CHEAT_OP.get(op, "运算%d" % op), s2)

    if t == 0xA:                                    # 把寄存器写进内存
        s = (w >> 20) & 0xF
        o = (w >> 8) & 0xF
        return "写 [%s] ← R%d，%d 字节" % (
            _CHEAT_OFFSET.get(o, "偏移%d" % o), s, width)

    if t == 0xB:
        return "保留指令 [0xB]，虚拟机会跳过"

    if t == 0xC:                                    # 扩展指令
        sub = (w >> 24) & 0xF
        if sub == 0:                                # C0：寄存器条件
            s = (w >> 12) & 0xF
            c = (w >> 16) & 0xF
            x = (w >> 8) & 0xF
            nx_ = (w >> 4) & 0xF
            op = _CHEAT_CMP.get(c, "条件%X" % c)
            if x == 5:                              # 和另一个寄存器比
                if nx_ == s:
                    always = c in (2, 4, 5)         # >= <= == 恒成立
                    return ("如果 R%d %s R%d [同一个寄存器，恒不成立] → 整段不执行"
                            "（原指令备份常见这种写法）" % (s, op, nx_)
                            if not always else
                            "如果 R%d %s R%d [同一个寄存器，恒成立] → 总是执行"
                            % (s, op, nx_))
                return "如果 R%d %s R%d → 执行下面，否则跳到 20000000" % (s, op, nx_)
            if x == 4:                              # 和立即数比
                val = words[1] if len(words) > 1 else 0
                return "如果 R%d %s %X → 执行下面，否则跳到 20000000" % (s, op, val)
            if x == 2:                              # R + 偏移
                off = (w & 0xF) << 32 | (words[1] if len(words) > 1 else 0)
                return "如果 [R%d+%X] %s … → 执行下面，否则跳到 20000000" % (
                    nx_, off, op)
            if x == 1:                              # 内存基址 + 偏移寄存器
                off = (w & 0xF) << 32 | (words[1] if len(words) > 1 else 0)
                return "如果 [内存+%X+R%d] %s … → 执行下面，否则跳到 20000000" % (
                    off, nx_, op)
            off = (w & 0xF) << 32 | (words[1] if len(words) > 1 else 0)
            return "如果 [内存+%X] %s … → 执行下面，否则跳到 20000000" % (off, op)
        if sub == 1:
            x = (w >> 4) & 0xF
            return _CHEAT_SAVE.get(x, "寄存器保存/恢复")
        if sub == 2:
            x = (w >> 20) & 0xF
            return "多位寄存器 [%s]，掩码 %X" % (
                _CHEAT_SAVE.get(x, "保存/恢复"), w & 0xFFFF)
        if sub == 3:
            return "读写静态寄存器 [C3]"
        return "扩展指令 [C%X]" % sub

    return "未识别 [%08X]" % w


def explain_cheats_text(text, resolver=None, addr_map=None, is_code=None):
    """整段金手指文本 → [(行号, 原文, 解读)]。

    addr_map: {行号: 地址}，走链算出来的落地地址，有就追加到说明后面。
    """
    rows = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        if (s.startswith("[") and s.endswith("]")) or \
                (s.startswith("{") and s.endswith("}")):
            rows.append((ln, s, "金手指标题"))
            continue
        words, bad = [], None
        for p in s.split():
            if len(p) == 8 and all(ch in "0123456789abcdefABCDEF" for ch in p):
                words.append(int(p, 16))
            else:
                bad = p
        if bad is not None:
            rows.append((ln, s, "不是 8 位十六进制：%s" % bad))
            continue
        addr = addr_map.get(ln) if addr_map else None
        rows.append((ln, s, explain_cheat_line(words, resolver, is_code, addr)))
    return rows


def abs_of_words(words, resolver):
    """这一行代码里能直接算出来的绝对地址（main/heap 偏移）。

    只有 0（静态写入）、1（内存条件）、5 且不带寄存器基址 才有确定的当下地址；
    其余的（[R15+xx]、循环、按键）要等运行时，这里返回 None。
    """
    if not words or resolver is None:
        return None
    w = words[0]
    t = (w >> 28) & 0xF
    if t not in (0x0, 0x1, 0x5):
        return None
    if t == 0x5 and ((w >> 12) & 0xF) != 0:
        return None
    off = ((w & 0xFF) << 32) | (words[1] if len(words) > 1 else 0)
    try:
        return resolver((w >> 20) & 0xF, off)
    except Exception:                               # noqa: BLE001
        return None


def trace_cheat_text(text, read, main=0, heap=0):
    """按当前内存把一条链走一遍，返回 {行号: 该行的地址}。

    第 1 行读指针、中间几行加偏移、最后一行写入：每行都会给出实际地址。
    读不通就停，后面的行自然没有地址。
    """
    toks = []
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s or (s.startswith("[") and s.endswith("]")):
            continue
        for p in s.split():
            if len(p) == 8:
                toks.append((ln, int(p, 16)))
    regs = [0] * 16
    out = {}

    def base(mem):
        return main if mem == 0 else (heap if mem == 1 else 0)

    i = 0
    n = len(toks)
    while i < n:
        ln, w = toks[i]
        t = w >> 28
        width = (w >> 24) & 0xF or 4
        m = (w >> 20) & 0xF
        r = (w >> 16) & 0xF
        a40 = ((w & 0xFF) << 32) | (toks[i + 1][1] if i + 1 < n else 0)
        if t == 0x0:
            out[ln] = base(m) + regs[r] + a40
            i += 4 if width == 8 else 3
        elif t == 0x4:
            regs[r] = (((toks[i + 1][1] << 32) | toks[i + 2][1])
                       if i + 2 < n else 0)
            i += 3
        elif t == 0x5:
            mode = (w >> 12) & 0xF
            if mode == 0:
                at = base(m) + a40
            elif mode == 1:
                at = regs[r] + a40
            elif mode == 2:
                at = regs[(w >> 8) & 0xF] + a40
            else:
                at = base(m) + regs[(w >> 8) & 0xF] + a40
            try:
                data, err = read(at, width)
            except Exception:                       # noqa: BLE001
                data, err = b"", 1
            if err or not data or len(data) < width:
                break                               # 链在这里断了
            regs[r] = int.from_bytes(data[:width], "little")
            out[ln] = at
            i += 2
        elif t == 0x6:
            use = (w >> 8) & 0xF
            o = (w >> 4) & 0xF
            out[ln] = regs[r] + (regs[o] if use else 0)
            i += 3
        elif t == 0x7:
            c = (w >> 12) & 0xF
            val = toks[i + 1][1] if i + 1 < n else 0
            mask = (1 << (8 * width)) - 1
            v = {0: regs[r] + val, 1: regs[r] - val, 2: regs[r] * val,
                 3: regs[r] << (val & 63), 4: regs[r] >> (val & 63)}.get(c)
            if v is not None:
                regs[r] = v & mask
            i += 2
        elif t == 0x9:
            op = (w >> 20) & 0xF
            s = (w >> 12) & 0xF
            imm = (w >> 8) & 0xF
            s2 = (w >> 4) & 0xF
            b = (toks[i + 1][1] if i + 1 < n else 0) if imm else regs[s2]
            mask = (1 << (8 * width)) - 1
            v = {0: regs[s] + b, 1: regs[s] - b, 2: regs[s] * b,
                 3: regs[s] << (b & 63), 4: regs[s] >> (b & 63),
                 5: regs[s] & b, 6: regs[s] | b, 7: ~regs[s], 8: regs[s] ^ b,
                 9: b}.get(op)
            if v is not None:
                regs[r] = v & mask
            i += 2 if imm else 1
        else:
            i += 1
    return out


class KeyDialog(object):
    """勾选按键组合 → 返回掩码（0 = 不要按键）；取消返回 None。"""

    KEYS = (("A", 0x1), ("B", 0x2), ("X", 0x4), ("Y", 0x8),
            ("L", 0x40), ("R", 0x80), ("ZL", 0x100), ("ZR", 0x200),
            ("+", 0x400), ("-", 0x800),
            ("左按下", 0x10), ("右按下", 0x20),
            ("左摇杆←", 0x10000), ("左摇杆↑", 0x20000),
            ("左摇杆→", 0x40000), ("左摇杆↓", 0x80000),
            ("右摇杆←", 0x100000), ("右摇杆↑", 0x200000),
            ("右摇杆→", 0x400000), ("右摇杆↓", 0x800000))

    @staticmethod
    def label(mask):
        return "+".join(n for n, b in KeyDialog.KEYS if mask & b)

    def __init__(self, root):
        self.root = root
        self.result = None
        self.vars = {}
        win = self.win = tk.Toplevel(root)
        win.title("添加按键")
        win.transient(root)
        win.resizable(False, False)
        f = ttk.Frame(win, padding=(14, 12, 14, 10))
        f.pack(fill="both", expand=True)
        for i, (name, bit) in enumerate(self.KEYS):
            v = tk.BooleanVar(value=False)
            self.vars[bit] = v
            ttk.Checkbutton(f, text=name, variable=v).grid(
                row=i // 4, column=i % 4, sticky="w", padx=(0, 16), pady=3)
        bar = ttk.Frame(f)
        bar.grid(row=5, column=0, columnspan=4, sticky="e", pady=(10, 0))
        ttk.Button(bar, text="取消", width=8,
                   command=self._cancel).pack(side="right")
        ttk.Button(bar, text="确定", width=8,
                   command=self._ok).pack(side="right", padx=(0, 8))
        win.bind("<Escape>", lambda e: self._cancel())
        win.protocol("WM_DELETE_WINDOW", self._cancel)

    def _mask(self):
        m = 0
        for bit, v in self.vars.items():
            if v.get():
                m |= bit
        return m

    def _ok(self):
        self.result = self._mask()
        self.win.destroy()

    def _cancel(self):
        self.result = None
        self.win.destroy()

    def show(self):
        self.win.update_idletasks()
        try:
            rx, ry = self.root.winfo_rootx(), self.root.winfo_rooty()
            rw, rh = self.root.winfo_width(), self.root.winfo_height()
            w, h = self.win.winfo_width(), self.win.winfo_height()
            self.win.geometry("+%d+%d" % (rx + (rw - w) // 2,
                                          ry + (rh - h) // 2))
        except tk.TclError:
            pass
        self.win.grab_set()
        self.win.wait_window()
        return self.result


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
        self.app._dialog(self.win, "cheat")      # 居中 + 记住位置（winpos.cheat）
        self.win.after(20, self.win.lift)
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


# ---------- 空闲寄存器分析（搬自 Breeze Studio 的 free_regs.py）
PURE_DEST = set("""
mov movz movn mvn add adds sub subs neg negs mul madd msub mneg smull umull smulh umulh smaddl umaddl
smsubl umsubl smnegl umnegl sdiv udiv and ands orr orn eor eon bic bics lsl lsr asr ror lslv lsrv asrv rorv
ubfx sbfx ubfiz sbfiz ubfm sbfm sxtb sxth sxtw uxtb uxth uxtw extr clz cls rbit rev rev16 rev32
csel csinc csinv csneg cset csetm cinc cinv cneg adr adrp
ldr ldrb ldrh ldrsb ldrsh ldrsw ldur ldurb ldurh ldursb ldursh ldursw
fcvtzs fcvtzu fcvtas fcvtau fcvtms fcvtmu fcvtns fcvtnu fcvtps fcvtpu umov smov fmov
""".split())
PURE_DEST_2 = {"ldp", "ldpsw"}
FLAG_WRITE = set("cmp cmn tst adds subs negs ands bics fcmp fcmpe".split())
FLAG_READ = set("""csel csinc csinv csneg cset csetm cinc cinv cneg adc adcs sbc sbcs ngc ngcs
ccmp ccmn fccmp fccmpe fcsel mrs msr cfinv axflag xaflag rmif setf8 setf16""".split())
CALL_NAME = {"bl", "blr", "blraa", "blraaz", "blrab", "blrabz"}
RETURN_NAME = {"ret", "retaa", "retab"}
COND_NAME = {"cbz", "cbnz", "tbz", "tbnz"}
STOP_NAME = {"br", "braa", "braaz", "brab", "brabz", "svc", "brk", "hvc", "smc", "udf",
             "eret", "drps", "hlt"}
NEVER_REGS = {18, 29, 30}
REG_RE = re.compile(r"(?<![A-Za-z0-9_.])([xw])(\d{1,2})(?![A-Za-z0-9_])")
FR_OVER, FR_CONV, FR_USED = 0, 1, 2


def _regs_in(text):
    return {int(n) for _k, n in REG_RE.findall(text) if int(n) <= 30}


def _reg_effects(mnem, ops):
    mnem = mnem.lower()
    ops = (ops or "").lower()
    parts = [p.strip() for p in ops.split(",")]
    written = set()
    rest = ops
    take = 2 if mnem in PURE_DEST_2 else (1 if mnem in PURE_DEST else 0)
    if take and len(parts) > take:
        heads = parts[:take]
        if all(REG_RE.fullmatch(h) for h in heads):
            written = {int(REG_RE.fullmatch(h).group(2)) for h in heads}
            rest = ",".join(parts[take:])
    read = _regs_in(rest)
    if "1716" in mnem:
        read |= {16, 17}
    written -= read
    flag_read = mnem in FLAG_READ or mnem.startswith("b.")
    flag_write = mnem in FLAG_WRITE and not flag_read
    return read, written, flag_read, flag_write


class FreeRegs(object):
    """哪些寄存器在这个位置可以随便用（不用保存）。"""

    def __init__(self, state, flags, steps, complete):
        self.overwritten = sorted(r for r, s in state.items() if s == FR_OVER)
        self.by_convention = sorted(r for r, s in state.items() if s == FR_CONV)
        self.flags = flags
        self.steps = steps
        self.complete = complete

    @property
    def free(self):
        return sorted(self.overwritten + self.by_convention)


def _special_disasm(word):
    """老 capstone 不认识的 PAC / LSE 原子指令（和 Breeze 一样自己解）。"""
    if word in (0xD65F0BFF, 0xD65F0FFF):
        return "retab", ""
    if (word & 0xFFFFF81F) == 0xD63F081F or (word & 0xFFFFF800) == 0xD73F0800:
        return "blraa", "x%d, x%d" % ((word >> 5) & 31, (word & 31) if (word >> 24) & 1 else 31)
    if (word & 0xFFFFF81F) == 0xD61F081F or (word & 0xFFFFF800) == 0xD71F0800:
        return "braa", ""
    if (word & 0x3F200C00) == 0x38200000:
        return "ldr", "x%d, [x%d], x%d" % (word & 31, (word >> 5) & 31, (word >> 16) & 31)
    if (word & 0x3FA07C00) == 0x08A07C00 or (word & 0xBFA07C00) == 0x08207C00:
        pair = 0 if word & 0x00800000 else 1
        s_, t_ = (word >> 16) & 31, word & 31
        return "cas", "x%d, x%d, x%d, x%d, [x%d]" % (s_, s_ + pair, t_, t_ + pair,
                                                       (word >> 5) & 31)
    if (word & 0xFF200400) == 0xF8200400:
        return "ldr", "x%d, [x%d]" % (word & 31, (word >> 5) & 31)
    return None


ENTRY_WORDS = {0xD503233F, 0xD503237F, 0xD503245F, 0xD50324DF}


def disasm_word(word, rva):
    """(mnemonic, 操作数) 或 None。"""
    global _CS
    if capstone is None:
        return None
    if _CS is None:
        _CS = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for ins in _CS.disasm(struct.pack("<I", word), rva):
        return ins.mnemonic, ins.op_str
    return None


def free_registers(read_word, rva, budget=600, max_forks=24, first_word=0, entry=False):
    """沿每条路径看：寄存器在“被读”之前先被写，就算空闲。搬自 Breeze。"""
    wanted = [r for r in range(31) if r not in NEVER_REGS]
    total = {r: FR_OVER for r in wanted}
    total_flags = [FR_OVER]
    steps = [0]
    complete = [True]

    def join(state, flags):
        for r in wanted:
            total[r] = max(total[r], state.get(r, FR_USED))
        total_flags[0] = max(total_flags[0], flags)

    def end(state, flags, low, callee, flag_verdict):
        for r in wanted:
            if r not in state:
                state[r] = FR_USED if r <= 8 else (low if r <= 17 else callee)
        join(state, flag_verdict if flags is None else flags)

    def walk(at, state, flags, seen, forks):
        while True:
            if len(state) == len(wanted) and flags is not None:
                return join(state, flags)
            if at in seen:
                return
            seen = seen | {at}
            steps[0] += 1
            word = first_word if at == rva and first_word else read_word(at)
            ins = (_special_disasm(word) or disasm_word(word, at)) if word is not None else None
            if steps[0] > budget or ins is None:
                complete[0] = complete[0] and ins is not None
                return end(state, flags, FR_USED, FR_USED, FR_USED)
            mnem, ops = ins[0].lower(), ins[1]
            read, written, flag_read, flag_write = _reg_effects(mnem, ops)
            for r in read:
                if r in total and r not in state:
                    state[r] = FR_USED
            if flag_read and flags is None:
                flags = FR_USED
            if mnem in RETURN_NAME:
                return end(state, flags, FR_CONV, FR_USED, FR_CONV)
            if mnem in STOP_NAME:
                return end(state, flags, FR_USED, FR_USED, FR_USED)
            if mnem in CALL_NAME:
                for r in wanted:
                    if r not in state and r <= 17:
                        state[r] = FR_USED if r <= 8 else FR_CONV
                if flags is None:
                    flags = FR_CONV
                at += 4
                continue
            for r in written:
                if r in total and r not in state:
                    state[r] = FR_OVER
            if flag_write and flags is None:
                flags = FR_OVER
            target = None
            if mnem == "b" or mnem.startswith("b.") or mnem in COND_NAME:
                m = re.search(r"#(-?0x[0-9a-f]+|-?\d+)\s*$", ops.lower())
                if m is None:
                    return end(state, flags, FR_USED, FR_USED, FR_USED)
                target = int(m.group(1), 0)
            if mnem == "b":
                at = target
                continue
            if target is not None:
                if forks >= max_forks:
                    complete[0] = False
                    return end(state, flags, FR_USED, FR_USED, FR_USED)
                walk(target, dict(state), flags, seen, forks + 1)
            at += 4

    walk(rva, {}, None, frozenset(), 0)
    first = first_word or read_word(rva)
    if entry or (first in ENTRY_WORDS):
        for r in range(9, 18):
            if total[r] == FR_USED:
                total[r] = FR_CONV
        total_flags[0] = min(total_flags[0], FR_CONV)
    return FreeRegs({r: s for r, s in total.items() if s != FR_USED},
                    total_flags[0], steps[0], complete[0])


# ====================================================================== ASM 钩子（照 Breeze 的 Hook here）
HOOK_SAVE = """sub    sp, sp, #0x60
stp    x0, x1, [sp, #0x00]
stp    x2, x3, [sp, #0x10]
stp    x4, x5, [sp, #0x20]
stp    x6, x7, [sp, #0x30]
mrs    x0, nzcv
str    x0, [sp, #0x40]"""

HOOK_RESTORE = """ldr    x0, [sp, #0x40]
msr    nzcv, x0
ldp    x6, x7, [sp, #0x30]
ldp    x4, x5, [sp, #0x20]
ldp    x2, x3, [sp, #0x10]
ldp    x0, x1, [sp, #0x00]
add    sp, sp, #0x60"""


def _ks():
    if keystone is None:
        raise NxError("没装 keystone-engine，做不了钩子（pip install keystone-engine）")
    return keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN)


def hook_cheat_words(at, word):
    """Breeze 的 [code] 存法：04000000 高字节 低 32 位 值。"""
    return "%08X %08X %08X" % (0x04000000 | ((at >> 32) & 0xFF), at & 0xFFFFFFFF, word)


class HookPlan(object):
    """一个钩子的计划：原指令、cave 地址、模板、汇编、金手印。"""

    def __init__(self, main, rva, word, cave, cave_end, insn="", free=None):
        self.main, self.rva, self.word = main, rva, word
        self.cave, self.cave_end = cave, cave_end
        self.free = free
        # 汇编器里一律用 main+偏移（和 Breeze 一致），不然 b code1+4 会算出十万八千里
        self.cave_rva = cave - main
        self.cave_end_rva = cave_end - main
        self.insn = insn
        self.note = ""                     # 从哪里来的（例如 AOB 字节），写进模板注释
        self.branch = 0x14000000 | (((self.cave_rva - rva) >> 2) & 0x3FFFFFF)

    def original_line(self):
        """原指令放进 cave 里跑：位置无关的写成指令，否则写 .word。"""
        if not self.insn:
            return ".word 0x%08X" % self.word
        try:
            enc, _ = _ks().asm(self.insn, self.cave_rva)
            if bytes(enc or b"") == struct.pack("<I", self.word):
                return self.insn
        except Exception:                     # noqa: BLE001
            pass
        return ".word 0x%08X   // %s" % (self.word, self.insn)

    def template(self, minimal=False):
        lines = self._template(minimal)
        if self.note:
            lines = ["// 来自 AOB  %s" % self.note] + lines
        return "\n".join(lines)

    def _template(self, minimal):
        if minimal:
            if self.free is not None and self.free.free:
                names = " ".join("x%d" % r for r in self.free.free)
            else:
                names = "无"
            flag = ("可改" if self.free is not None and self.free.flags != FR_USED
                    else "在用")
            head = ["// 精简模板   空闲：%s   标志位：%s%s"
                    % (names, flag,
                       "  （有分叉没追完）"
                       if self.free is not None and not self.free.complete else "")]
            return head + [
                "",
                "// 你的代码写在这里",
                "",
                self.original_line(),
                "b code1+4",
            ]
        return [
            "// M+%X  %s" % (self.rva, self.insn or ".word 0x%08X" % self.word),
            "// 下面是你自己的代码：可以改 x0..x7 / sp 以上的值，不能改 x8 以上",
            "// 写数例子：mov w8, #999 / str w8, [x19, #0x1234]",
            "",
            HOOK_SAVE,
            "",
            "// 你的代码写在这里",
            "",
            HOOK_RESTORE,
            "",
            self.original_line(),
            "b code1+4",
        ]

    def assemble(self, script):
        # keystone 只吃 ASCII，中文注释先剔掉（显示用的模板不受影响）
        clean = "".join(c if ord(c) < 128 else "" for c in script)
        src = "code1 = 0x%X\ncave_start = 0x%X\n%s\n" % (self.rva, self.cave_rva, clean)
        try:
            enc, _n = _ks().asm(src, self.cave_rva)
        except Exception as e:                # noqa: BLE001
            raise NxError("汇编失败：%s" % e)
        code = bytes(enc or b"")
        if not code or len(code) % 4:
            raise NxError("这段脚本汇编出来是空的")
        if self.cave_rva + len(code) > self.cave_end_rva:
            raise NxError("cave 不够放：需要 %d 字节，只剩 %d"
                          % (len(code), self.cave_end_rva - self.cave_rva))
        words = list(struct.unpack("<%dI" % (len(code) // 4), code))
        return words, code

    def cheat_text(self, words):
        """钩子的金手指代码行（**不带** [名称] 那一行：金手指条目的标题单独存）"""
        lines = [hook_cheat_words(self.rva, self.word),        # 关掉时恢复的原指令
                 hook_cheat_words(self.rva, self.branch)]      # 入口：b cave
        for i, w in enumerate(words):
            lines.append(hook_cheat_words(self.cave_rva + 4 * i, w))
        if sum(len(l.split()) for l in lines) > 256:
            raise NxError("金手指超过 256 个字，cave 太长了")
        return "\n".join(lines)


class HookDialog(object):
    """钩子对话框：脚本 / 汇编预览 / 写入内存 / 加入金手指。"""

    def __init__(self, app, plan):
        self.app = app
        self.plan = plan
        self.win = tk.Toplevel(app.root)
        self.win.title("做 ASM 钩子 — M+%X" % plan.rva)
        self.app._dialog(self.win, "hook", "860x640")
        top = ttk.Frame(self.win)
        top.pack(fill="x", padx=8, pady=(8, 4))
        ttk.Label(top, text="名称").pack(side="left")
        self.name = ttk.Entry(top, width=34)
        self.name.insert(0, "asm M+%X" % plan.rva)
        self.name.pack(side="left", padx=(4, 12))
        self.minimal = tk.BooleanVar(value=True)
        cb = ttk.Checkbutton(top, text="精简模板",
                             variable=self.minimal, command=self._regen)
        cb.pack(side="left", padx=(0, 12))
        Tip(cb, "勾上（默认）：不存/不恢复寄存器，顶部会列出这个位置能随便用的寄存器（Breeze 的做法）；\n"
                "取消：一律保存 x0~x7 + nzcv，更安全但 cave 大 64 字节")
        ttk.Label(top, text="入口 M+%X    cave M+%X" % (plan.rva, plan.cave),
                  foreground="#6b7684").pack(side="left")

        self.script = tk.Text(self.win, wrap="none", font=MONO, height=19, undo=True)
        self.script.pack(fill="both", expand=True, padx=8)
        self.script.insert("1.0", plan.template(self.minimal.get()))

        ttk.Label(self.win, text="汇编结果", foreground="#6b7684").pack(anchor="w", padx=8, pady=(6, 0))
        self.out = tk.Text(self.win, wrap="none", font=MONO, height=7, bg="#f6f7f9")
        self.out.pack(fill="both", expand=True, padx=8, pady=(2, 6))

        bar = ttk.Frame(self.win)
        bar.pack(fill="x", padx=8, pady=(0, 8))
        ttk.Button(bar, text="检查", width=7, command=self.check).pack(side="left")
        Tip(bar.winfo_children()[-1], "用 keystone 汇编一遍，看看 cave 长什么样、放不放得下")
        ttk.Button(bar, text="写入内存", width=9, command=self.write).pack(side="left", padx=6)
        Tip(bar.winfo_children()[-1], "把 cave 写进去，再把入口改成 b cave；先备份原指令")
        ttk.Button(bar, text="加入金手指", width=10, command=self.to_cheat).pack(side="left")
        Tip(bar.winfo_children()[-1], "生成 [code] 块加到 金手指页，导出就是 <BID>.txt 里的一节")
        ttk.Button(bar, text="还原原指令", width=10, command=self.revert).pack(side="left", padx=6)
        ttk.Button(bar, text="关闭", width=7, command=self.win.destroy).pack(side="right")
        self.status = ttk.Label(bar, text="第一次用先点「检查」", foreground="#6b7684")
        self.status.pack(side="left", padx=8)
        self.words = None
        self.code = b""

    # ---- 动作
    def _regen(self):
        self.script.delete("1.0", "end")
        self.script.insert("1.0", self.plan.template(self.minimal.get()))
        self.words, self.code = None, b""
        self._status("已换成%s模板" % ("精简" if self.minimal.get() else "保存寄存器"))

    def _status(self, text, bad=False):
        self.status.config(text=text, foreground="#b00020" if bad else "#2b6b3a")

    def check(self, quiet=False):
        try:
            self.words, self.code = self.plan.assemble(self.script.get("1.0", "end"))
        except NxError as e:
            self._status(str(e), True)
            return False
        rows = ["M+%-8X %08X  b #0x%X   ← 入口被换成这条"
                % (self.plan.rva, self.plan.branch, self.plan.cave)]
        for i, w in enumerate(self.words):
            at = self.plan.cave + 4 * i
            rows.append("M+%-8X %08X  %s" % (at, w, disasm_one(struct.pack("<I", w), at)))
        self.out.delete("1.0", "end")
        self.out.insert("1.0", "\n".join(rows))
        if not quiet:
            self._status("✓ 汇编通过：cave %d 字节" % len(self.code))
        return True

    def write(self):
        if not self.check(quiet=True):
            return
        n = self.app.n
        if not n:
            self._status("先连接", True)
            return
        base = self.plan.main + self.plan.rva
        try:
            old, err = n.read(base, 4)
            if err:
                raise NxError("读不到入口 0x%X" % base)
            n.write(self.plan.cave, self.code)      # 先写 cave（绝对地址）
            n.write(base, struct.pack("<I", self.plan.branch))       # 再把入口改成 b cave
        except (NxError, OSError) as e:
            self._status("写入失败：%s" % e, True)
            return
        self.app._hook_backup[(self.plan.main, self.plan.rva)] = old
        self._status("✓ 已写入：入口 M+%X，回去试一下；不对就点「还原原指令」" % self.plan.rva)

    def revert(self):
        n = self.app.n
        if not n:
            self._status("先连接", True)
            return
        base = self.plan.main + self.plan.rva
        old = self.app._hook_backup.get((self.plan.main, self.plan.rva))
        if not old:
            old = struct.pack("<I", self.plan.word)
        try:
            n.write(base, old)
        except (NxError, OSError) as e:
            self._status("还原失败：%s" % e, True)
            return
        self._status("✓ 已还原 M+%X 的原指令" % self.plan.rva)

    def to_cheat(self):
        if not self.check(quiet=True):
            return
        try:
            text = self.plan.cheat_text(self.words)
        except NxError as e:
            self._status(str(e), True)
            return
        app = self.app
        app.cheats.append({"name": self.name.get().strip() or "asm",
                           "lines": text.splitlines(), "on": False, "saved": None})
        app.cheat_sel = len(app.cheats) - 1
        app.cheat_render()
        app.cheat_load()
        app.nb.select(app.t_cheat)
        self._status("✓ 已加入金手指列表（第 %d 条）" % len(app.cheats))


class PatchDialog(object):
    """改一条指令（4 字节）：预览 / 写入 / 还原 / 加入金手指。"""

    def __init__(self, app, addr, rva, word):
        self.app, self.addr, self.rva, self.old = app, addr, rva, word
        self.win = tk.Toplevel(app.root)
        self.win.title("改指令 — M+%X" % rva)
        self.app._dialog(self.win, "patch", "620x340")
        f = ttk.Frame(self.win, padding=10)
        f.pack(fill="both", expand=True)
        ttk.Label(f, text="原指令  %s  %08X" % (disasm_one(struct.pack("<I", word), addr), word),
                  foreground="#6b7684").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(8, 0))
        ttk.Label(row, text="新指令").pack(side="left")
        self.text = ttk.Entry(row, width=40, font=MONO)
        self.text.insert(0, disasm_one(struct.pack("<I", word), addr))
        self.text.pack(side="left", padx=(4, 6))
        self.text.bind("<Return>", lambda e: self.check())
        ttk.Label(row, text="（不到 4 字节的部分会自动补 nop）").pack(side="left")
        self.name = ttk.Entry(f, width=30)
        nrow = ttk.Frame(f)
        nrow.pack(fill="x", pady=(8, 0))
        ttk.Label(nrow, text="金手指名").pack(side="left")
        self.name.insert(0, "patch M+%X" % rva)
        self.name.pack(side="left", padx=(4, 0))
        self.out = tk.Text(f, height=6, font=MONO, bg="#f6f7f9", wrap="none")
        self.out.pack(fill="both", expand=True, pady=(8, 0))
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="检查", width=7, command=self.check).pack(side="left")
        ttk.Button(bar, text="写入内存", width=9, command=self.write).pack(side="left", padx=6)
        ttk.Button(bar, text="还原", width=7, command=self.revert).pack(side="left")
        ttk.Button(bar, text="加入金手指", width=10, command=self.to_cheat).pack(side="left", padx=6)
        ttk.Button(bar, text="关闭", width=7, command=self.win.destroy).pack(side="right")
        self.status = ttk.Label(bar, text="", foreground="#6b7684")
        self.status.pack(side="left", padx=8)
        self.words = None
        self.check()

    def _status(self, text, bad=False):
        self.status.config(text=text, foreground="#b00020" if bad else "#2b6b3a")

    def check(self):
        src = self.text.get().strip()
        if not src:
            self._status("先写一条指令", True)
            return False
        try:
            enc, _n = _ks().asm(src, self.addr)
        except Exception as e:                  # noqa: BLE001
            self._status("汇编失败：%s" % e, True)
            return False
        code = bytes(enc or b"")
        if not code:
            self._status("汇编出来是空的", True)
            return False
        if len(code) > 4:
            self._status("只能改一条 4 字节指令（这段是 %d 字节）" % len(code), True)
            return False
        pad = (4 - len(code)) // 4
        code = (code + b"\x1F\x20\x03\xD5" * pad)[:4]      # 不到 4 字节就补 nop
        self.words = struct.unpack("<I", code)[0]
        self.out.delete("1.0", "end")
        self.out.insert("1.0", "M+%X  %08X  %s\n（写入后会把原来那条 %08X 覆盖掉）"
                              % (self.rva, self.words, src, self.old))
        self._status("✓ 新指令 %08X" % self.words)
        return True

    def write(self):
        if not self.check():
            return
        n = self.app.n
        if not n:
            self._status("先连接", True)
            return
        try:
            old, err = n.read(self.addr, 4)
            if err:
                raise NxError("读不到原指令")
            n.write(self.addr, struct.pack("<I", self.words))
        except (NxError, OSError) as e:
            self._status("写入失败：%s" % e, True)
            return
        self.app._hook_backup[(self.addr - self.rva, self.rva)] = old
        self._status("✓ 已写入，回去试；不对就点「还原」")

    def revert(self):
        n = self.app.n
        if not n:
            self._status("先连接", True)
            return
        old = self.app._hook_backup.get((self.addr - self.rva, self.rva))
        try:
            n.write(self.addr, old or struct.pack("<I", self.old))
        except (NxError, OSError) as e:
            self._status("还原失败：%s" % e, True)
            return
        self._status("✓ 已还原")

    def to_cheat(self):
        if not self.check():
            return
        text = "\n".join([hook_cheat_words(self.rva, self.old),
                          hook_cheat_words(self.rva, self.words)])
        app = self.app
        app.cheats.append({"name": self.name.get().strip() or "patch",
                           "lines": text.splitlines(), "on": False, "saved": None})
        app.cheat_sel = len(app.cheats) - 1
        app.cheat_render()
        app.cheat_load()
        app.nb.select(app.t_cheat)
        self._status("✓ 已加入金手指列表")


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
        global filedialog
        if not isinstance(filedialog, _MsgBox):
            filedialog = _MsgBox(root, filedialog)      # 打开/保存对话框也摆到主窗口上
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
        # 解读表单独一套：行高比别处矮 2px
        st.configure("Expl.Treeview", rowheight=17, background="#ffffff",
                     fieldbackground="#ffffff", borderwidth=1, relief="solid")
        st.configure("Treeview", rowheight=22, background="#ffffff",
                     fieldbackground="#ffffff")
        for name in ("Treeview", "Grid.Treeview", "Expl.Treeview"):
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
        # 上一次**扫描**时的原始值（字节流，和 hits 同顺序）：变类条件用它当基准；
        # 显示用的 _vals / _prev_vals 会被翻页、自动刷新、刷新值改写，不能拿来当筛选基准
        self._scan_raw = b""
        self._scan_sec = None        # 上一次扫描/筛选用时（秒），常驻在「候选」标签里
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
        self._watch_lock_job = None
        self._watch_lock_busy = False
        self._page = None
        self._region_rows = []
        self._picked = None
        self._ptr_result = None
        self._ctx_region = None
        self._suppress = False
        self.res_hex = None
        self._locked = False
        self._emu = False          # 当前是不是模拟器后端（模拟器上范围固定为全部可读写）
        self._hook_backup = {}     # (main, rva) → 原 4 字节，还原用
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
        self.cheats = []             # 金手指页：([{"name": str, "lines": [str, ...]}, ...])
        self.cheat_sel = None
        self._cheat_dlg = None       # 制作金手指弹窗（非模态，同时只开一个）
        self._mv_apply = None        # 弹窗打开时，主页面改字节同步给它
        self._buf_start = 0          # 内存页当前缓冲的起始地址（0x2000 一段）
        self.q = queue.Queue()
        self._prog_lock = threading.Lock()
        self._prog_t = 0.0
        self._prog_start = 0.0
        self._job_gen = 0            # 重置/断开时 +1，旧任务的结果全部作废
        self._tls = threading.local()
        root.title("%s v%s - by露易娘" % (APP_NAME, APP_VER))
        self._set_window_icon(root)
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
        root.update_idletasks()      # 先把布局算完
        root.deiconify()             # 再显示：窗口一出现就是搭好的样子

    def _set_window_icon(self, root):
        """窗口/任务栏图标：优先 img/app.png（Tk 直接读 PNG），没有再退回 app.ico。"""
        png = resource_path(os.path.join("img", "app.png"))
        ico = resource_path(os.path.join("img", "app.ico"))
        if os.path.exists(png):
            img = None
            try:                        # 先缩到 64 再交给 Tk，任务栏才不会糊
                from PIL import Image, ImageTk
                img = ImageTk.PhotoImage(
                    Image.open(png).convert("RGBA").resize((64, 64), Image.LANCZOS))
            except Exception:           # noqa: BLE001
                try:
                    img = tk.PhotoImage(file=png)
                except tk.TclError:
                    img = None
            if img is not None:
                try:
                    self._icon_img = img            # 保存引用，不然会被回收
                    root.iconphoto(True, img)       # True：之后弹出的 Toplevel 也用
                    return
                except tk.TclError:
                    pass
        if os.path.exists(ico):
            try:
                root.iconbitmap(ico)
                root.iconbitmap(default=ico)
            except tk.TclError:
                pass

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
        self.b_emu = ttk.Button(bar, text="连接模拟器", command=self.connect_emu)
        self.b_emu.pack(side="left", padx=(10, 0))
        Tip(self.b_emu, "模拟器开启GDB端口6543")
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(bar, text="暂停", width=6, command=self.do_pause).pack(side="left")
        ttk.Button(bar, text="继续", width=6, command=self.do_resume).pack(side="left", padx=4)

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
        b_to = ttk.Button(bar2, text="指针扫描", width=8, command=self.ptr_from_header)
        b_to.pack(side="left")

        ttk.Button(bar2, text="进制换算", width=8,
                   command=self.unit_tool).pack(side="left", padx=(10, 0))
        b_heap = ttk.Button(bar2, text="计算heap+", width=9,
                            command=self.heap_expr)
        b_heap.pack(side="left", padx=(6, 0))

        self._tab_bg = ttk.Style(self.root).lookup("TFrame", "background") or "#f0f0f0"
        self.tabbar = tk.Frame(self.root, bg=self._tab_bg)
        self.tabbar.pack(fill="x", padx=8, pady=(2, 0))
        self.pages = ttk.Frame(self.root)
        self.pages.pack(fill="both", expand=True, padx=8, pady=(0, 4))
        # 不让页签内容撑高：Code / 金手指页比窗口高时，会把下面的状态栏和进度条挤没
        self.pages.pack_propagate(False)
        self.nb = TabHost(self.pages)
        self.t_search = ttk.Frame(self.pages, padding=8)
        self.t_mem = ttk.Frame(self.pages, padding=8)
        self.t_watch = ttk.Frame(self.pages, padding=8)
        self.t_ptr = ttk.Frame(self.pages, padding=8)
        self.t_cheat = ttk.Frame(self.pages, padding=8)
        self.t_about = ttk.Frame(self.pages, padding=8)
        self.t_xwatch = ttk.Frame(self.pages, padding=8)
        self.t_code = ttk.Frame(self.pages, padding=8)
        self._build_search()
        self._build_mem()
        self._build_watch()
        self._build_ptr()
        self._build_cheats()
        self._build_about()
        self._build_xwatch()
        self._build_code()
        self._build_tabs()

        sb = ttk.Frame(self.root)
        sb.pack(fill="x")
        self.status = _StatusBar(sb, text="就绪", anchor="w", padding=(10, 2))
        self.status.pack(side="left", fill="x", expand=True)
        # 连接信息放最底行右侧：一整行宽度，不会再被顶栏的按钮挤掉
        self.info = ttk.Label(sb, text="未连接", foreground="#6b7684",
                              padding=(0, 2, 10, 2))
        self.info.pack(side="right")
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
        self.b_memmap = ttk.Button(lhead, text="刷新", width=5,
                                   command=self.memmap_refresh)
        self.b_memmap.pack(side="right")
        self.b_memmap.config(state="disabled")     # 没连接之前不让点
        lwrap = ttk.Frame(left)
        lwrap.pack(fill="both", expand=True, pady=(4, 0))
        self.meminfo = ttk.Treeview(lwrap, columns=("type", "start", "end", "perm"),
                                    show="headings", selectmode="browse")
        for c, txt, w in (("type", "类型", 65), ("start", "起址", 95),
                          ("end", "止址", 95), ("perm", "权限", 36)):
            self.meminfo.heading(c, text=txt)
            # 前三列宽固定，多出来的宽度全部给「权限」，右侧不再留空
            self.meminfo.column(c, width=w, anchor="center", stretch=(c == "perm"))
        msb = attach_scroll(lwrap, self.meminfo)

        def _align_head():
            """标题行的右边缘和列表框（不含滚动条）对齐。"""
            try:
                sw = max(msb.winfo_width(), msb.winfo_reqwidth(), 16)
                lhead.pack_configure(padx=(0, sw))
            except tk.TclError:
                pass

        self.root.after_idle(_align_head)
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
        self.scope.bind("<<ComboboxSelected>>", lambda e: self.on_scope())

        row2 = ttk.Frame(right)
        row2.pack(fill="x", pady=(8, 0))
        ttk.Label(row2, text="类型").pack(side="left")
        self.vtype = ttk.Combobox(row2, values=list(TYPES), width=8, state="readonly")
        self.vtype.set("4 字节")
        self.vtype.pack(side="left", padx=4)
        ttk.Label(row2, text="条件").pack(side="left")
        # 宽度要放得下「未知初始值」（5 个汉字≈10 个字符宽）
        self.cond = ttk.Combobox(row2, values=CONDS, width=13, state="readonly")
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
        Tip(self.b_first, "重新扫一遍全部范围找这个值（实机会先抓一份约 3 GB 的快照，\n"
                       "之后再换值条件就只在本地上筛，不用再读设备）")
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
        self.b_undo = ttk.Button(row3, text="撤销上一步", command=self.undo_search)
        self.b_undo.pack(side="left")
        Tip(self.b_undo, "撤销上一次搜索（只支持撤一步，撤完就置灰）")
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
        self.tree = ttk.Treeview(wrap, columns=("addr", "heap", "old", "val", "bytes"),
                                 show="headings", style="Grid.Treeview")
        self.tree.tag_configure("odd", background="#FFF0F3")
        for c, txt, w in (("addr", "地址", 70), ("heap", "模块", 118),
                          ("old", "上次值", 100), ("val", "当前值", 100),
                          ("bytes", "字节", 110)):
            self.tree.heading(c, text=txt)
            self.tree.column(c, width=w, anchor="center")
        attach_scroll(wrap, self.tree)
        self.tree.bind("<Double-1>", lambda e: self.edit_value())
        self.hit_menu = tk.Menu(self.root, tearoff=0)
        self.hit_menu.add_command(label="修改数值…", command=self.edit_value)
        self.hit_menu.add_command(label="跳转到内存页", command=self.open_hit)
        self.hit_menu.add_command(label="复制地址", command=self.copy_hit_addr)
        self.hit_menu.add_command(label="计算 heap+ 表达式", command=self.heap_from_hit)
        self.hit_menu.add_command(label="复制 heap+/main+", command=self.copy_hit_heap)
        self.hit_menu.add_command(label="指针扫描这个地址", command=self.ptr_from_hit)
        self.hit_menu.add_command(label="添加到监视列表", command=self.hit_to_watch)
        self.hit_menu.add_command(label="制作金手指…", command=self.hit_to_cheat)
        self.hit_menu.add_command(label="读写追踪这个地址",
                                  command=self.who_from_hit, state="disabled")
        self.hit_menu.add_separator()
        self.hit_menu.add_command(label="删除该行（从结果里过滤掉）", command=self.delete_hit)
        self.tree.bind("<Button-3>", self.popup_hit)
        self._scan_state(False)      # 初始：没候选/没历史 → 再次搜索、撤销上一步都点不了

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
        cols = ("refresh", "note", "expr", "addr", "bytes", "type", "val", "hex")
        self.watch_tree = ttk.Treeview(wrap, columns=cols, show="tree headings",
                                       style="Grid.Treeview")
        self.watch_tree.heading("#0", text="锁定")
        self.watch_tree.column("#0", width=52, anchor="center", stretch=False)
        for c, txt, w in (("refresh", "刷新", 56), ("note", "备注", 110),
                          ("expr", "表达式 / 地址", 205), ("addr", "当前地址", 108),
                          ("bytes", "字节", 102), ("type", "类型", 84),
                          ("val", "值", 92), ("hex", "HEX", 104)):
            self.watch_tree.heading(c, text=txt)
            self.watch_tree.column(c, width=w, anchor="center",
                                   stretch=(c == "expr"))
        self.watch_tree.tag_configure("odd", background="#FFF0F3")
        attach_scroll(wrap, self.watch_tree)

        self.watch_menu = tk.Menu(self.root, tearoff=0)
        self.watch_menu.add_command(label="跳转到内存查看", command=self.watch_jump)
        self.watch_menu.add_command(label="复制地址", command=self.watch_copy)
        self.watch_menu.add_command(label="编辑备注…", command=self.watch_edit_note)
        self.watch_menu.add_command(label="计算 heap+ 表达式（当前地址）",
                                    command=self.heap_from_watch)
        self.watch_menu.add_command(label="指针扫描这个地址", command=self.ptr_from_watch)
        self.watch_menu.add_command(label="修改数值…", command=self.watch_edit_dialog)
        self.watch_menu.add_command(label="制作金手指…", command=self.watch_to_cheat)
        self.watch_menu.add_command(label="读写追踪这个地址",
                                    command=self.who_from_watch, state="disabled")
        self.watch_menu.add_separator()
        self.watch_menu.add_command(label="删除该行", command=self.watch_del)
        self.watch_tree.bind("<Button-3>", self.watch_popup)
        self.watch_tree.bind("<Double-1>", self.watch_dclick)
        self.watch_tree.bind("<Button-1>", self.watch_click, add="+")

        self.watch_type_menu = tk.Menu(self.root, tearoff=0)
        for t in TYPES:
            self.watch_type_menu.add_command(
                label=t, command=lambda t=t: self.watch_set_type(t))

    # ---- Watch（读写追踪这个地址，模拟器专属，照 Breeze 的面板做）
    def _m(self, addr):
        """绝对地址 → Breeze 的写法：main 模块里是 M+偏移，否则原样十六进制。"""
        try:
            base = self.n.main_addr if self.n else 0
        except AttributeError:
            base = 0
        if base and base <= addr < base + 0x8000000:
            return "M+%X" % (addr - base)
        return "%X" % addr

    def _build_xwatch(self):
        f = self.t_xwatch
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Label(bar, text="地址").pack(side="left")
        self.x_addr = ttk.Entry(bar, width=14)
        self.x_addr.pack(side="left", padx=(3, 8))
        Tip(self.x_addr, "要盯着看的地址（十六进制）；从内存页 / 搜索结果 / 监视列表右键"
                        "「读写追踪这个地址」会自动带过来")
        ttk.Label(bar, text="字节").pack(side="left")
        self.x_size = ttk.Combobox(bar, values=("1", "2", "4", "8"), width=3,
                                   state="readonly")
        self.x_size.set("4")
        self.x_size.pack(side="left", padx=(3, 8))
        Tip(self.x_size, "观察几个字节（硬件观察点只支持 1/2/4/8）")
        ttk.Label(bar, text="访问类型").pack(side="left")
        self.x_kind = ttk.Combobox(bar, values=("写", "读", "读写"), width=5,
                                   state="readonly")
        self.x_kind.set("读写")
        self.x_kind.pack(side="left", padx=(3, 10))
        Tip(self.x_kind, "写 = 谁改了这个值；读 = 谁读了它；读写 = 两边都要")
        self.b_xstart = ttk.Button(bar, text="开始监视", width=8, command=self.xwatch_start)
        self.b_xstart.pack(side="left")
        Tip(self.b_xstart, "开始监控后一直跑，直到你点「停止」；\n"
                          "每次命中会把游戏停一下、记下指令和寄存器。热点地址会明显变卡，但不会自动停")
        self.b_xstop = ttk.Button(bar, text="停止", width=6, command=self.xwatch_stop,
                                  state="disabled")
        self.b_xstop.pack(side="left", padx=4)
        ttk.Button(bar, text="清空", width=6,
                   command=self.xwatch_clear).pack(side="left")
        ttk.Button(bar, text="刷新", width=6,
                   command=self.xwatch_refresh).pack(side="left", padx=4)
        self.x_follow = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="实时更新", variable=self.x_follow).pack(side="left",
                                                                      padx=(6, 0))
        Tip(bar.winfo_children()[-1], "勾上：命中实时进表；不勾：只在你点「刷新」时更新")
        self.x_info = ttk.Label(bar, text="", foreground="#24506e")
        self.x_info.pack(side="right", padx=6)

        body = ttk.PanedWindow(f, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(8, 0))
        left = ttk.Frame(body)
        cols = ("rw", "insn", "caller", "count", "before", "after", "last")
        heads = ("访问", "指令地址", "调用者", "次数", "访问前", "访问后", "最后命中")
        widths = (46, 120, 110, 46, 80, 80, 78)
        self.x_tree = ttk.Treeview(left, columns=cols, show="headings",
                                   selectmode="browse", style="Grid.Treeview")
        for c, h, w in zip(cols, heads, widths):
            self.x_tree.heading(c, text=h)
            self.x_tree.column(c, width=w, anchor="w")
        attach_scroll(left, self.x_tree)
        body.add(left, weight=3)

        self.x_detail = tk.Text(body, width=52, font=MONO, wrap="word",
                                bg="#fbfbfd", fg="#2b3440", padx=6, pady=4,
                                borderwidth=0, highlightthickness=0)
        self.x_detail.tag_configure("k", foreground="#6b7684")
        self.x_detail.tag_configure("v", foreground="#12324f")
        self.x_detail.insert("end", "选中一行看调用者和寄存器\n", "k")
        self.x_detail.config(state="disabled")
        body.add(self.x_detail, weight=2)
        self.x_tree.bind("<<TreeviewSelect>>", self.xwatch_detail)
        self.x_tree.bind("<Double-1>", self.xwatch_jump)

        self.x_menu = tk.Menu(self.root, tearoff=0)
        self.x_menu.add_command(label="转到这条指令（内存页）", command=self.xwatch_jump)
        self.x_menu.add_command(label="在代码调试页查看这条指令",
                                        command=self.xwatch_to_code)
        self.x_menu.add_command(label="复制指令地址", command=self.xwatch_copy_pc)
        self.x_menu.add_command(label="复制调用者", command=self.xwatch_copy_caller)
        self.x_menu.add_separator()
        self.x_menu.add_command(label="复制指令", command=self.xwatch_copy_insn)
        self.x_menu.add_separator()
        self.x_menu.add_command(label="做 ASM 钩子…", command=self.hook_from_watch)
        Tip(self.x_menu, "在这条指令上做一个 ASM 钩子（cave + 跳回）")
        self.x_tree.bind("<Button-3>", self.xwatch_menu)
        self._x_shown = 0
        self._x_rows = {}          # (类型, PC) → iid
        self._x_last = {}          # (类型, PC) → 最后一次命中

    def xwatch_start(self):
        if not self.n:
            self.status.config(text="先连接模拟器")
            return
        if not self._can_watch():
            self.status.config(text="「读写追踪这个地址」只能在连接模拟器时用：\n"
                                    "实机 Noexes 拿不到 PC 和寄存器")
            return
        try:
            addr = int(self.x_addr.get().strip().replace("0x", "").replace("0X", ""), 16)
        except ValueError:
            self.status.config(text="地址填十六进制，例：21C93FA0BC 或 M+1D4038")
            return
        size = int(self.x_size.get() or 4)
        kind = {"写": "w", "读": "r", "读写": "rw"}.get(self.x_kind.get(), "rw")
        self.xwatch_clear()
        try:
            self.n.watch_start(addr, size, kind, 0)      # 0 = 不限次数，一直监到手动停
        except NxError as e:
            self.status.config(text="× " + str(e).splitlines()[0])
            return
        self.b_xstop.config(state="normal")
        self.conf["watch_last"] = {"addr": addr, "size": size, "kind": kind}
        save_conf(self.conf)     # 万一异常退出，下次连接时用来清掉遗留的观察点
        self.x_info.config(text="监视 %s（%d 字节，%s）" % (self._m(addr), size, self.x_kind.get()))
        self.status.config(text="读写追踪已开始：%s（%s）。命中时游戏会停一下再放行"
                                 % (self._m(addr), self.x_kind.get()))

    def xwatch_stop(self):
        if self.n and getattr(self.n, "watch_supported", lambda: False)():
            try:
                self.n.watch_stop()
            except NxError:
                pass
        self.b_xstop.config(state="disabled")
        self._xwatch_pull()
        self.x_info.config(text="已停止：%d 次命中 / %d 条指令"
                                % (len(self.n.watch_hits) if self.n else 0,
                                   len(self._x_rows)))

    def xwatch_refresh(self):
        self._xwatch_pull()

    def xwatch_clear(self):
        self.x_tree.delete(*self.x_tree.get_children())
        self._x_shown = 0
        self._x_rows = {}
        self._x_last = {}
        if self.n and getattr(self.n, "watch_supported", lambda: False)():
            self.n.watch_hits = []
        self.x_info.config(text="")
        self.x_detail.config(state="normal")
        self.x_detail.delete("1.0", "end")
        self.x_detail.insert("end", "选中一行看调用者和寄存器\n", "k")
        self.x_detail.config(state="disabled")

    def _xwatch_pull(self):
        """把后端新收到的命中按「指令」合并进表（同一指令只占一行，次数自增）。"""
        n = self.n
        if not n or not getattr(n, "watch_hits", None):
            return
        hits = n.watch_hits
        if len(hits) <= self._x_shown:
            return
        for h in hits[self._x_shown:]:
            key = (h["kind"], h["pc"])
            # 同一条指令只占一行：保留信息最全的那份（后来的空字段不覆盖已有值）
            old = self._x_last.get(key)
            if old is None:
                self._x_last[key] = dict(h)
            else:
                for k2 in ("insn", "val", "before", "lr", "sp", "regs_all",
                           "stack", "thread"):
                    if not old.get(k2) and h.get(k2):
                        old[k2] = h[k2]
                old["time"] = h["time"]
            iid = self._x_rows.get(key)
            if iid is None:
                iid = self.x_tree.insert("", "end", values=(
                    h["kind"], self._m(h["pc"]), self._m(h.get("lr", 0)),
                    1, h.get("before", ""), h.get("val", ""),
                    time.strftime("%H:%M:%S", time.localtime(h["time"]))))
                self._x_rows[key] = iid
            else:
                try:
                    cnt = int(self.x_tree.item(iid, "values")[3]) + 1
                except (ValueError, IndexError):
                    cnt = 1
                self.x_tree.set(iid, "count", cnt)
                if h.get("val"):           # 重复命中没值，别把旧值盖成空
                    self.x_tree.set(iid, "before", h.get("before", ""))
                    self.x_tree.set(iid, "after", h.get("val", ""))
                self.x_tree.set(iid, "last", time.strftime("%H:%M:%S",
                                                           time.localtime(h["time"])))
        self._x_shown = len(hits)

    def _xwatch_poll(self):
        if self.x_follow.get():
            self._xwatch_pull()
        n = self.n
        running = bool(n and getattr(n, "watch_running", False))
        self.b_xstop.config(state="normal" if running else "disabled")
        if n and getattr(n, "watch_hits", None):
            err = getattr(n, "watch_error", "")
            self.x_info.config(text="%s：%d 次命中 / %d 条指令%s"
                                    % ("监视中" if running else "已停止",
                                       len(n.watch_hits), len(self._x_rows),
                                       ("（%s）" % err) if err else ""))

    def _code_ranges(self):
        return [(r.addr, r.end) for r in (self.regions or []) if r.perm & 4]

    def xwatch_detail(self, ev=None):
        """右栏：指令 / 调用栈 / 全部寄存器 / 栈（对齐 Breeze 的详情栏）。"""
        sel = self.x_tree.selection()
        self.x_detail.config(state="normal")
        self.x_detail.delete("1.0", "end")
        h, kind = None, ""
        if sel:
            vals = self.x_tree.item(sel[0], "values")
            kind = str(vals[0])
            h = self._x_last.get((kind, self._addr_of(vals[1])))
        if not h:
            self.x_detail.insert("end", "选中一行看调用栈 / 寄存器 / 栈\n", "k")
            self.x_detail.config(state="disabled")
            return

        def kv(k, v=""):
            self.x_detail.insert("end", "%-8s" % k, "k")
            if v:
                self.x_detail.insert("end", v + "\n", "v")
            else:
                self.x_detail.insert("end", "\n", "")

        def line(text, tag="v"):
            self.x_detail.insert("end", text + "\n", tag)

        kv("指令", "%s  %s" % (self._m(h["pc"]), h.get("insn", "?")))
        kv("调用者", "%s（LR）" % self._m(h.get("lr", 0)))
        kv("线程", str(h.get("thread", "") or "-"))
        kv("当前值", "%s（访问前 %s）" % (h.get("val", "") or "-",
                                    h.get("before", "") or "-"))
        kv("命中次数", "%d 次" % self._x_count(kind, h["pc"]))

        # 调用栈：栈里扫代码指针（没有符号表，只能给地址）
        st = h.get("stack") or b""
        code = self._code_ranges()
        words, frames = [], []
        for i in range(0, max(0, len(st) - 7), 8):
            w = struct.unpack_from("<Q", st, i)[0]
            words.append(w)
            if any(a <= w < b for a, b in code):
                frames.append((i, w))
        self.x_detail.insert("end", "\n调用栈（栈里扫到的代码指针，内层在前）\n", "k")
        if frames:
            for k, (off, w) in enumerate(frames[:6]):
                line("  %d  %-12s  sp+%02X" % (k, self._m(w), off))
        else:
            line("  （栈里没扫到代码指针，参考上面的调用者）", "k")

        ra = h.get("regs_all") or {}
        self.x_detail.insert("end", "\n寄存器\n", "k")
        row = []
        for n in ["x%d" % i for i in range(31)] + ["sp", "pc"]:
            if n in ra:
                row.append("%s=%X" % (n.rjust(3), ra[n]))
                if len(row) == 2:
                    line("  " + "   ".join(row))
                    row = []
        if row:
            line("  " + "   ".join(row))
        if "cpsr" in ra:
            line("  cpsr=%X" % ra["cpsr"])

        if words:
            self.x_detail.insert("end", "\n栈内容 (sp+)\n", "k")
            for i, w in enumerate(words[:8]):
                hit = any(a <= w < b for a, b in code)
                line("  sp+%02X = %016X%s" % (i * 8, w,
                                               ("   ← " + self._m(w)) if hit else ""),
                     "v")
        self.x_detail.config(state="disabled")

    def _x_count(self, kind, pc):
        iid = self._x_rows.get((kind, pc))
        if not iid:
            return 0
        try:
            return int(self.x_tree.item(iid, "values")[3])
        except (ValueError, IndexError):
            return 0

    def xwatch_copy_caller(self):
        cur = self.xwatch_current()
        if not cur:
            return
        sel = self.x_tree.selection()
        lr = self.x_tree.item(sel[0], "values")[2] if sel else ""
        self.copy_text(str(lr))
        self.status.config(text="已复制调用者 %s" % lr)

    def _hit_sel_addr(self):
        """搜索结果表当前选中的地址；没选或解析失败返回 0。"""
        sel = self.tree.selection()
        if not sel:
            return 0
        try:
            return int(self.tree.item(sel[0], "values")[0], 16)
        except (ValueError, IndexError, tk.TclError):
            return 0

    def _addr_of(self, text):
        """"M+1D4038" / "21C93FA0BC" → 绝对地址。"""
        s = str(text).strip()
        try:
            if s.upper().startswith("M+"):
                base = self.n.main_addr if self.n else 0
                return base + int(s[2:], 16)
            return int(s, 16)
        except ValueError:
            return 0

    # ---- 计算 heap+ 表达式（选中地址 - heap 头 = heap+偏移）
    def heap_first(self):
        """heap 区第一个地址：后端给了就用它，否则取堆段里最小的那个。"""
        h = getattr(self.n, "heap_addr", 0) if self.n else 0
        if h:
            return h
        hs = [r.addr for r in (self.regions or [])
              if r.type == 0x05 and r.readable]
        return min(hs) if hs else 0

    def heap_expr(self, addr=None):
        """「计算 heap+ 表达式」窗口：两个地址都能改，结果可复制。"""
        win = tk.Toplevel(self.root)
        win.title("计算 heap+ 表达式")
        f = ttk.Frame(win, padding=12)
        f.pack(fill="both", expand=True)
        f.columnconfigure(1, weight=1)

        def parse(box, name):
            s = box.get().strip().replace("0x", "").replace("0X", "")
            if not s:
                return None
            try:
                return int(s, 16)
            except ValueError:
                raise ValueError("「%s」要填十六进制数字" % name)

        ttk.Label(f, text="heap 头部地址").grid(row=0, column=0, sticky="w", pady=4)
        e_base = ttk.Entry(f, width=22)
        e_base.grid(row=0, column=1, sticky="we", padx=(8, 0), pady=4)
        hb = self.heap_first()
        if hb:
            e_base.insert(0, "%X" % hb)

        ttk.Label(f, text="选中地址").grid(row=1, column=0, sticky="w", pady=4)
        e_addr = ttk.Entry(f, width=22)
        e_addr.grid(row=1, column=1, sticky="we", padx=(8, 0), pady=4)
        a0 = addr or self.sel or self.cur or 0
        if a0:
            e_addr.insert(0, "%X" % a0)

        ttk.Label(f, text="结果").grid(row=2, column=0, sticky="w", pady=(12, 4))
        e_res = ttk.Entry(f, width=24, state="readonly")
        e_res.grid(row=2, column=1, sticky="we", padx=(8, 0), pady=(12, 4))
        tip = ttk.Label(f, text="", foreground="#6b7684", wraplength=400,
                        justify="left")
        tip.grid(row=3, column=0, columnspan=2, sticky="w")

        def _set(txt, note):
            e_res.config(state="normal")
            e_res.delete(0, "end")
            e_res.insert(0, txt)
            e_res.config(state="readonly")
            tip.config(text=note)

        def calc():
            try:
                base = parse(e_base, "heap 头部地址")
                ad = parse(e_addr, "选中地址")
            except ValueError as e:
                _set("", str(e))
                return ""
            if base is None or ad is None:
                _set("", "两个地址都要填")
                return ""
            if ad < base:
                _set("", "选中地址比 heap 头小：%X < %X" % (ad, base))
                return ""
            off = ad - base
            txt = "heap+%X" % off
            _set(txt, "偏移 %d（0x%X）" % (off, off))
            return txt

        def do_copy():
            txt = calc() or e_res.get().strip()
            if not txt:
                return
            self.copy_text(txt)
            tip.config(text="已复制 " + txt)

        row = ttk.Frame(f)
        row.grid(row=4, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(row, text="计算", width=7, command=calc).pack(side="left")
        ttk.Button(row, text="复制", width=7, command=do_copy).pack(side="left", padx=6)
        ttk.Button(row, text="关闭", width=7, command=win.destroy).pack(side="left")

        for box in (e_base, e_addr):
            box.bind("<KeyRelease>", lambda e: calc())
            box.bind("<Return>", lambda e: calc())
        calc()
        # 按内容实际大小定窗口（fit=True：不用上次记下的旧尺寸，位置仍然记得）
        win.update_idletasks()
        w = max(340, f.winfo_reqwidth() + 8)
        h = max(200, f.winfo_reqheight() + 8)
        self._dialog(win, "win_heapexpr", "%dx%d" % (w, h), fit=True)
        win.lift()
        e_addr.focus_set()
        e_addr.select_range(0, "end")

    def heap_from_hit(self):
        sel = self.tree.selection()
        if not sel:
            return
        self.heap_expr(self._addr_of(self.tree.item(sel[0], "values")[0]))

    def heap_from_mem(self):
        a = self.sel or self.cur or 0
        if not a:
            self.status.config(text="先在十六进制区选中一个字节")
            return
        self.heap_expr(a)

    def heap_from_watch(self):
        it = self._watch_sel()
        if not it:
            return
        a = it.get("addr") or 0
        if not a:
            try:
                a = self._watch_addr(it) or 0
            except Exception:                    # noqa: BLE001
                a = 0
        if not a:
            self.status.config(text="这一行还没解析出地址，先刷新一下")
            return
        self.heap_expr(a)

    def xwatch_current(self):
        sel = self.x_tree.selection()
        if not sel:
            return None
        vals = self.x_tree.item(sel[0], "values")
        h = self._x_last.get((str(vals[0]), self._addr_of(vals[1])))
        if not h:
            return None
        return h["pc"], h.get("insn", ""), h

    def xwatch_copy_pc(self):
        cur = self.xwatch_current()
        if not cur:
            return
        txt = self._m(cur[0])
        self.copy_text(txt)
        self.status.config(text="已复制指令地址 %s" % txt)

    def xwatch_copy_insn(self):
        cur = self.xwatch_current()
        if not cur:
            return
        self.copy_text(cur[1])
        self.status.config(text="已复制指令：%s" % cur[1])

    def xwatch_jump(self, ev=None):
        cur = self.xwatch_current()
        if not cur:
            return
        self.nb.select(self.t_mem)
        self.goto_addr(cur[0], keep_text=False)

    # ---- ASM 钩子（Breeze 的 Hook here）
    def code_cave(self, size=0x100):
        """在 main 的可执行段里找一段够大的全零尾部（Breeze 的 cave 位置）。"""
        n = self.n
        main = getattr(n, "main_addr", 0) if n else 0
        regs = [r for r in (self.regions or [])
                if (r.perm & 4) and main <= r.addr < main + 0x8000000]
        for r in sorted(regs, key=lambda x: x.addr, reverse=True):
            data, err = n.read(r.addr, r.size)
            if err or not data:
                continue
            i = len(data)
            while i > 0 and data[i - 1] == 0:
                i -= 1
            if len(data) - i >= size:
                cave = (r.addr + i + 0xF) & ~0xF
                return cave, r.addr + len(data)
        return 0, 0

    def hook_dialog(self, addr, note=""):
        if not self.n:
            self.status.config(text="先连接")
            return
        if not self._can_watch():
            self.status.config(text="ASM 钩子要连接模拟器才能用（实机拿不到寄存器）")
            return
        if keystone is None:
            messagebox.showerror("钩子", "没装 keystone-engine，做不了钩子\n\n"
                                        "pip install keystone-engine")
            return
        main = getattr(self.n, "main_addr", 0)
        if not main or not (main <= addr < main + 0x8000000):
            self.status.config(text="只能对 main 模块里的代码做钩子：0x%X 不在 main 里" % addr)
            return
        rva = addr - main
        raw, err = self.n.read(addr, 4)
        if err or len(raw) < 4:
            self.status.config(text="读不到 0x%X 的指令" % addr)
            return
        word = struct.unpack("<I", raw[:4])[0]
        if (word >> 26) == 5:
            messagebox.showinfo("钩子", "M+%X 已经是一条跳转（可能是别的钩子），换个地方" % rva)
            return
        cave, cave_end = self.code_cave(0x100)
        if not cave:
            messagebox.showerror("钩子", "main 的代码段里找不到空白区放 cave")
            return
        plan = HookPlan(main, rva, word, cave, cave_end, disasm_one(raw[:4], addr))
        plan.note = note
        try:                       # 空闲寄存器分析（Breeze 的 free_regs）
            def read_word(rv):
                d, err = self.n.read(main + rv, 4)
                if err or len(d) < 4:
                    return None
                return struct.unpack("<I", d)[0]
            plan.free = free_registers(read_word, rva, first_word=word)
        except Exception:          # noqa: BLE001 - 分析失败就不列空闲寄存器
            plan.free = None
        dlg = HookDialog(self, plan)
        dlg.win.lift()

    def hook_from_mem(self):
        a = self.sel or self.cur
        if not a:
            self.status.config(text="先在内存里点一个字节（那里应该是一条指令）")
            return
        self.hook_dialog(a)

    def hook_from_watch(self):
        cur = self.xwatch_current()
        if not cur:
            self.status.config(text="先在 Watch 表里选一行")
            return
        self.hook_dialog(cur[0])

    def xwatch_to_code(self):
        """从读写追踪跳到代码调试页，定位到这条命中指令。"""
        cur = self.xwatch_current()
        if not cur:
            self.status.config(text="先在读写追踪里选一行")
            return
        addr = cur[0]
        self.nb.select(self.t_code)
        self.code_show(addr)
        self._code_select(addr)
        self.status.config(text="代码调试页已跳到 %s" % self._m(addr))

    def xwatch_menu(self, ev):
        iid = self.x_tree.identify_row(ev.y)
        if not iid:
            return
        self.x_tree.selection_set(iid)
        self._sync_watch_items()
        self.x_menu.tk_popup(ev.x_root, ev.y_root)

    def who_watched(self, addr):
        """各处右键：「读写追踪这个地址」→ 切到 Watch 页并直接开始监控"""
        if not self._can_watch():
            self.status.config(text="「读写追踪这个地址」要连接模拟器才能用：\n"
                                    "实机 Noexes 拿不到 PC / 寄存器")
            return
        self.nb.select(self.t_xwatch)
        self.x_addr.delete(0, "end")
        self.x_addr.insert(0, addr_plain(addr))
        self.xwatch_start()

    def _sync_watch_items(self):
        """右键菜单里的 Watch 项：实机时置灰。"""
        ok = self._can_watch()
        st = "normal" if ok else "disabled"
        for menu, label in ((getattr(self, "hit_menu", None), "读写追踪这个地址"),
                            (getattr(self, "watch_menu", None), "读写追踪这个地址"),
                            (getattr(self, "mem_menu", None), "读写追踪这个地址"),
                            (getattr(self, "ptr_menu", None), "读写追踪这个地址"),
                            (getattr(self, "mem_menu", None), "做 ASM 钩子（这里的指令）…"),
                            (getattr(self, "c_menu", None), "做 ASM 钩子（当前指令）…"),
                            (getattr(self, "x_menu", None), "做 ASM 钩子…"),
                            (getattr(self, "x_menu", None), None)):
            if menu is None:
                continue
            try:
                end = menu.index("end")
            except tk.TclError:
                continue
            for i in range(int(end) + 1 if end is not None else 0):
                try:
                    if label and menu.entrycget(i, "label") == label:
                        menu.entryconfig(i, state=st)
                except tk.TclError:
                    continue

    # ---- 代码调试（反汇编查看，Breeze 的 Code 页最小版）
    def _build_code(self):
        f = self.t_code
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Label(bar, text="地址").pack(side="left")
        self.c_addr = ttk.Entry(bar, width=14)
        self.c_addr.pack(side="left", padx=(4, 6))
        self.c_addr.bind("<Return>", lambda e: self.code_goto())
        Tip(self.c_addr, "十六进制地址，或 M+偏移 / main+偏移")
        b = ttk.Button(bar, text="跳转", width=6, command=self.code_goto)
        b.pack(side="left")
        b = ttk.Button(bar, text="上一页", width=8, command=lambda: self.code_page(-1))
        b.pack(side="left", padx=(8, 0))
        b = ttk.Button(bar, text="下一页", width=8, command=lambda: self.code_page(1))
        b.pack(side="left", padx=4)
        b = ttk.Button(bar, text="跳到 PC", width=11, command=self.code_pc)
        b.pack(side="left", padx=(8, 0))
        Tip(b, "暂停一下读寄存器里的 PC，把列表跳过去，然后自动继续跑")
        self.c_count = ttk.Combobox(bar, values=("48", "96", "192"), width=4,
                                    state="readonly")
        self.c_count.set("96")
        self.c_count.pack(side="left", padx=(8, 0))
        self.c_count.bind("<<ComboboxSelected>>",
                          lambda e: self.code_show(self._code_base))
        self.c_info = ttk.Label(bar, text="", foreground="#6b7684")
        self.c_info.pack(side="left", padx=10)

        dbar = ttk.Frame(f)
        dbar.pack(fill="x", pady=(6, 0))
        ttk.Label(dbar, text="调试").pack(side="left")
        for _txt, _cmd in (("断点 F9", self.code_break),
                           ("运行到 F4", self.code_runto),
                           ("单步进入 F11", self.code_step),
                           ("单步跳过 F10", self.code_over),
                           ("继续 F5", self.code_continue),
                           ("停止调试", self.code_stop),
                           ("跳到 PC", self.code_pc)):
            _b = ttk.Button(dbar, text=_txt, command=_cmd)
            _b.pack(side="left", padx=(6, 0))
        Tip(dbar.winfo_children()[-1],
            "把 PC 所在的那段代码显示出来，不改运行状态")
        self.c_state = ttk.Label(dbar, text="未连接", foreground="#6b7684")
        self.c_state.pack(side="left", padx=10)

        body = ttk.PanedWindow(f, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(8, 0))
        wrap = ttk.Frame(body)
        self.c_tree = ttk.Treeview(wrap, columns=("addr", "word", "insn", "ops"),
                                   show="headings", selectmode="browse",
                                   style="Grid.Treeview")
        for c, txt, w in (("addr", "地址", 120), ("word", "机器码", 86),
                          ("insn", "指令", 90), ("ops", "操作数", 480)):
            self.c_tree.heading(c, text=txt)
            self.c_tree.column(c, width=w, anchor="w",
                               stretch=(c == "ops"))
        attach_scroll(wrap, self.c_tree)
        body.add(wrap, weight=3)

        # 右栏：寄存器 / 内存（Breeze Code 页的右侧那块）
        right = ttk.Frame(body)
        self.c_nb = ttk.Notebook(right)
        self.c_nb.pack(fill="both", expand=True)
        rf = ttk.Frame(self.c_nb)
        self.c_nb.add(rf, text="寄存器")
        rbar = ttk.Frame(rf)
        rbar.pack(fill="x", pady=(2, 2))
        self.c_reg_info = ttk.Label(rbar, text="停在断点上才能读", foreground="#6b7684")
        self.c_reg_info.pack(side="left")
        ttk.Button(rbar, text="刷新", width=5,
                   command=self.code_regs).pack(side="right")
        self.c_regs = tk.Text(rf, font=MONO, wrap="none", bg="#fbfbfd", fg="#2b3440",
                              borderwidth=0, highlightthickness=0)
        self.c_regs.pack(fill="both", expand=True)
        self.c_regs.insert("end", "用「运行到」或断点命中后，这里显示 x0~x30 / sp / pc")
        self.c_regs.config(state="disabled")

        mf = ttk.Frame(self.c_nb)
        self.c_nb.add(mf, text="内存")
        mbar = ttk.Frame(mf)
        mbar.pack(fill="x", pady=(2, 2))
        ttk.Label(mbar, text="地址").pack(side="left")
        self.c_mem_addr = ttk.Entry(mbar, width=13)
        self.c_mem_addr.pack(side="left", padx=3)
        self.c_mem_addr.bind("<Return>", lambda e: self.code_mem())
        ttk.Button(mbar, text="<", width=3,
                   command=lambda: self.code_mem(-0x100)).pack(side="left")
        ttk.Button(mbar, text=">", width=3,
                   command=lambda: self.code_mem(0x100)).pack(side="left", padx=(2, 4))
        ttk.Button(mbar, text="跳到 PC", width=7,
                   command=lambda: self.code_mem(0, True)).pack(side="left")
        self.c_mem = tk.Text(mf, font=MONO, wrap="none", bg="#fbfbfd", fg="#2b3440",
                             borderwidth=0, highlightthickness=0)
        self.c_mem.pack(fill="both", expand=True)
        self.c_mem.config(state="disabled")
        body.add(right, weight=2)
        self.c_tree.bind("<Double-1>", lambda e: self.code_hook())

        self.c_menu = tk.Menu(self.root, tearoff=0)
        self.c_menu.add_command(label="做 ASM 钩子（当前指令）…", command=self.code_hook)
        self.c_menu.add_command(label="修改指令（补丁）…", command=self.code_patch)
        self.c_menu.add_command(label="谁调用了它（调用者）…", command=self.code_callers)
        self.c_menu.add_command(label="在代码里搜字节（AOB）…", command=self.code_find)
        self.c_menu.add_command(label="设置 / 取消断点（F9）", command=self.code_break)
        self.c_menu.add_command(label="单步进入（F11）", command=self.code_step)
        self.c_menu.add_command(label="单步跳过（F10）", command=self.code_over)
        self.c_menu.add_command(label="停止调试（拆掉断点并继续）",
                                command=self.code_stop)
        self.c_menu.add_command(label="运行到当前指令（F4）", command=self.code_runto)
        self.c_menu.add_command(label="跟随跳转", command=self.code_follow)
        self.c_menu.add_separator()
        self.c_menu.add_command(label="复制地址", command=self.code_copy_addr)
        self.c_menu.add_command(label="复制指令", command=self.code_copy_insn)
        self.c_menu.add_command(label="在内存页查看", command=self.code_to_mem)
        self.c_tree.bind("<Button-3>", self.code_popup)
        self.c_tree.bind("<F9>", lambda e: self.code_break())
        self.c_tree.bind("<F4>", lambda e: self.code_runto())
        self.c_tree.bind("<F5>", lambda e: self.code_continue())
        self.c_tree.bind("<F11>", lambda e: self.code_step())
        self.c_tree.bind("<F10>", lambda e: self.code_over())
        self._code_base = 0
        self._code_rows = {}
        self.c_breaks = set()
        self.c_break_orig = {}
        for k, v in (self.conf.get("break_orig") or {}).items():
            try:
                self.c_break_orig[int(str(k), 16)] = bytes.fromhex(str(v))
            except (ValueError, TypeError):
                pass

    def code_goto(self):
        txt = self.c_addr.get().strip().replace("0x", "").replace("0X", "")
        if not txt:
            return
        low = txt.lower()
        try:
            if low.startswith("m+") or low.startswith("main+"):
                base = getattr(self.n, "main_addr", 0) if self.n else 0
                if not base:
                    self.status.config(text="还没连接，不知道 main 在哪")
                    return
                addr = base + int(txt.split("+", 1)[1], 16)
            else:
                addr = int(txt, 16)
        except ValueError:
            self.status.config(text="地址填十六进制，例：808BA000 或 M+1000")
            return
        self.code_show(addr)

    def code_show(self, addr):
        if not self.n:
            self.status.config(text="先连接")
            return
        try:
            cnt = int(self.c_count.get())
        except ValueError:
            cnt = 96
        keep_sel = None
        try:
            cur = self.code_pick()
            keep_sel = cur[0] if cur else None
        except Exception:                    # noqa: BLE001
            keep_sel = None
        self._code_base = addr
        data, err = self.n.read(addr, cnt * 4)
        if err or not data:
            self.c_info.config(text="0x%X 读不到" % addr)
            return
        self.c_addr.delete(0, "end")
        self.c_addr.insert(0, "%X" % addr)
        self.c_tree.delete(*self.c_tree.get_children())
        self._code_rows = {}
        for a, raw, mnem, ops in disasm_all(data, addr):
            hint = ""
            w = struct.unpack("<I", raw[:4])[0] if len(raw) >= 4 else 0
            if (w >> 26) == 5:
                hint = "   ← 跳转"
            iid = self.c_tree.insert("", "end",
                                     values=(("● " if a in getattr(self, "c_breaks", ())
                                              else "") + self._m(a),
                                             "%08X" % w if len(raw) >= 4 else "",
                                             mnem, ops + hint))
            self._code_rows[iid] = a
        self.c_info.config(text="%s 起，%d 条指令" % (self._m(addr), len(self._code_rows)))
        kids = self.c_tree.get_children()
        if keep_sel is not None:            # 重画后保持选中，方便连续按 F9
            for iid in kids:
                if self._code_rows.get(iid) == keep_sel:
                    self.c_tree.selection_set(iid)
                    self.c_tree.see(iid)
                    break
        if kids and keep_sel is None:
            self.c_tree.see(kids[0])

    def code_page(self, delta):
        try:
            cnt = int(self.c_count.get())
        except ValueError:
            cnt = 96
        self.code_show(max(0, self._code_base + delta * cnt * 4))

    def code_pc(self):
        if not self.n:
            self.status.config(text="先连接")
            return

        def job():
            if getattr(self.n, "running", False):      # 在跑才需要暂停一下读 PC
                self.n.pause()
                try:
                    return self.n._stop_regs().get("pc", 0)
                finally:
                    self.n.resume()
            return self.n._stop_regs().get("pc", 0)       # 已经停着就直接读，别放行

        def done(pc):
            if pc:
                self.code_show(pc)
            else:
                self.c_info.config(text="没读到 PC")

        self.run(job, done, "读 PC…", on_error=lambda m: self.c_info.config(text=str(m)))

    def code_pick(self):
        sel = self.c_tree.selection()
        if not sel:
            return None
        a = self._code_rows.get(sel[0], 0)
        vals = self.c_tree.item(sel[0], "values")
        return a, str(vals[1]), ("%s %s" % (vals[2], vals[3])).strip()

    def code_copy_addr(self):
        cur = self.code_pick()
        if not cur:
            return
        self.copy_text("%X" % cur[0])
        self.status.config(text="已复制地址 %X" % cur[0])

    def code_copy_insn(self):
        cur = self.code_pick()
        if not cur:
            return
        self.copy_text(cur[2])
        self.status.config(text="已复制指令：%s" % cur[2])

    def code_to_mem(self):
        cur = self.code_pick()
        if not cur:
            return
        self.nb.select(self.t_mem)
        self.goto_addr(cur[0], keep_text=False)

    def code_hook(self):
        cur = self.code_pick()
        if not cur:
            self.status.config(text="先在代码调试页选一条指令")
            return
        self.hook_dialog(cur[0])

    def code_popup(self, ev):
        iid = self.c_tree.identify_row(ev.y)
        if not iid:
            return
        self.c_tree.selection_set(iid)
        self._sync_watch_items()
        self.c_menu.tk_popup(ev.x_root, ev.y_root)

    def code_regs(self, regs=None):
        """刷新寄存器面板（停在断点上直接读；运行中就短暂暂停一下）。"""
        if not self.n or not self._can_watch():
            return
        if regs is None and getattr(self.n, "running", True):
            def job():
                self.n.dbg_stop()
                try:
                    return self.n.regs_now()
                finally:
                    self.n.dbg_continue()
            self.run(job, self._code_regs_fill, "读寄存器…",
                     on_error=lambda m: self.c_reg_info.config(text=str(m)))
            return
        self._code_regs_fill(regs if regs is not None else self.n.regs_now())

    def _code_regs_fill(self, regs):
        self.c_regs.config(state="normal")
        self.c_regs.delete("1.0", "end")
        if not regs:
            self.c_regs.insert("end", "没读到寄存器", "")
        else:
            for i in range(0, 31, 2):
                a = regs.get("x%d" % i, 0)
                b = regs.get("x%d" % (i + 1), 0)
                self.c_regs.insert("end", "x%-2d %016X    x%-2d %016X\n" % (i, a, i + 1, b))
            self.c_regs.insert("end", "\nsp   %016X    pc   %016X\n"
                                      % (regs.get("sp", 0), regs.get("pc", 0)))
            if "cpsr" in regs:
                self.c_regs.insert("end", "cpsr %08X\n" % regs["cpsr"])
        self.c_regs.config(state="disabled")
        pc = (regs or {}).get("pc", 0)
        self.c_reg_info.config(text=("停在 %s" % self._m(pc)) if pc else "（没停）")

    def code_mem(self, delta=0, to_pc=False):
        """右栏内存面板：给地址 / 翻页 / 看 PC。"""
        if not self.n:
            return
        addr = 0
        if to_pc:
            if getattr(self.n, "running", True):
                self.n.dbg_stop()
                addr = self.n.regs_now().get("pc", 0)
                self.n.dbg_continue()
            else:
                addr = self.n.regs_now().get("pc", 0)
        else:
            base = getattr(self, "_c_mem_base", 0)
            txt = self.c_mem_addr.get().strip()
            if txt:
                base = self._addr_of(txt)
            addr = max(0, base + delta)
        if not addr:
            return
        self._c_mem_base = addr
        self.c_mem_addr.delete(0, "end")
        self.c_mem_addr.insert(0, "%X" % addr)
        data, err = self.n.read(addr, 0x100)
        self.c_mem.config(state="normal")
        self.c_mem.delete("1.0", "end")
        if err or not data:
            self.c_mem.insert("end", "读不到 0x%X\n" % addr)
        else:
            for off in range(0, len(data), 16):
                ch = data[off:off + 16]
                h = " ".join("%02X" % b for b in ch)
                a = "".join(chr(b) if 32 <= b < 127 else "." for b in ch)
                self.c_mem.insert("end", "%s  %-47s |%s|\n" % (self._m(addr + off), h, a))
        self.c_mem.config(state="disabled")

    # ---- 断点命中提示
    def _code_arm(self):
        """装了断点、游戏在跑：每 120 ms 看一眼有没有 T 包，命中就报出来。

        以前这里是后台线程死循环读 socket，会和「装/拆断点」的 Z0 命令抢同一个 socket：
        OK 被线程吃掉 → 工具以为拆失败 → 游戏一直在 brk 上停着（看上去就是「卡死」）。
        现在改成 Tk 线程轮询，拿不到锁就不读，永远不会和命令打架。
        """
        if not (self._can_watch() and getattr(self, "c_breaks", None)):
            return
        if getattr(self, "_code_job", None):
            return
        n = self.n
        deadline = time.time() + 120

        def tick():
            self._code_job = None
            if not self.n or self.n is not n or not self.c_breaks or time.time() > deadline:
                self._code_waiting = False
                return
            pkt = ""
            if getattr(n, "sock", None) and n.lock.acquire(blocking=False):
                try:
                    pkt = n._read_packet_timeout(0.05)
                except (OSError, NxError, AttributeError):
                    pkt = ""
                finally:
                    n.lock.release()
            if pkt and pkt.startswith("T"):
                pc = n._pc_of(pkt)
                if pc:
                    self._code_waiting = False
                    n.running = False               # 断点命中：目标现在是停着的
                    msg = "断点命中：停在 %s（F5 继续 / F9 取消断点）" % self._m(pc)
                    self.status.config(text=msg)
                    self.c_info.config(text=msg)
                    self.code_show(pc)
                    self.code_regs()
                    self._code_state()
                    return
            self._code_job = self.root.after(120, tick)

        self._code_waiting = True
        self._code_job = self.root.after(120, tick)

    def _code_disarm(self):
        job = getattr(self, "_code_job", None)
        if job:
            try:
                self.root.after_cancel(job)
            except (tk.TclError, ValueError):
                pass
            self._code_job = None
        self._code_waiting = False
    def _code_need(self):
        if not self.n or not self._can_watch():
            self.status.config(text="断点 / 运行到需要连接模拟器")
            return False
        if getattr(self.n, "watch_running", False):
            self.status.config(text="先停掉读写追踪，再用断点")
            return False
        return True

    def code_break(self):
        cur = self.code_pick()
        if not cur or not self._code_need():
            return
        self._code_disarm()
        addr = cur[0]
        on = addr not in self.c_breaks
        running = bool(getattr(self.n, "running", False))
        if on:                     # 装之前先把原指令抄下来，拆不掉时靠它救
            try:
                raw_orig, err = self.n.read(addr, 4)
            except (NxError, OSError):
                raw_orig, err = b"", "read"
            if not err and raw_orig and len(raw_orig) >= 4:
                self.c_break_orig[addr] = bytes(raw_orig[:4])
                self._save_break_orig()
        try:
            ok = self.n.dbg_break(addr, on, resume=(on or running))
        except (NxError, OSError) as e:
            self.status.config(text="× %s" % str(e).splitlines()[0])
            return
        forced = False
        if not ok and not on:      # z0 被拒（换过连接，断点表丢了）→ 原指令写回内存
            forced = self._force_restore(addr)
            ok = forced
        if not ok:
            self.status.config(
                text="× %s断点没成：模拟器没回 OK，也没记下原指令——"
                     "重启模拟器再连一次会自动清理" % ("设置" if on else "取消"))
            return
        if on:
            self.c_breaks.add(addr)
        else:
            self.c_breaks.discard(addr)
            self.c_break_orig.pop(addr, None)
            self._save_break_orig()
        keep = self._code_base
        self.code_show(keep)
        self._code_select(addr)       # 刷新列表会丢选中，选回来才能连按 F9
        self.conf["breaks"] = sorted(self.c_breaks)   # 崩溃后下次连接能清掉残留的 brk
        save_conf(self.conf)
        if on:
            self._code_arm()
            self.status.config(text="已设置断点 %s：跑到这里会停住（F5 继续 / F9 取消）"
                                    % self._m(addr))
        elif forced:
            self.status.config(text="已取消断点 %s：z0 被拒，已把原指令直接写回内存"
                                    % self._m(addr))
        elif running:
            self.status.config(text="已取消断点 %s，游戏继续运行" % self._m(addr))
        else:
            self.status.config(text="已取消断点 %s；游戏还停着 → F5 继续 / F10 单步"
                                    % self._m(addr))
        self._code_state()

    def _code_select(self, addr):
        """把代码调试页里 addr 那一行重新选中（刷新列表后保持选中，F9 能连按）。"""
        for iid in self.c_tree.get_children():
            try:
                if self._addr_of(self.c_tree.item(iid, "values")[0]) == addr:
                    self.c_tree.selection_set(iid)
                    self.c_tree.focus(iid)
                    self.c_tree.see(iid)
                    return
            except (tk.TclError, IndexError):
                continue

    def _save_break_orig(self):
        self.conf["break_orig"] = {"%X" % a: b.hex()
                                  for a, b in self.c_break_orig.items()}
        save_conf(self.conf)

    def _force_restore(self, addr):
        """z0 被拒时（换过连接，模拟器的断点表丢了）拿原指令直接写回内存。"""
        orig = self.c_break_orig.get(addr)
        if not orig:
            return False
        try:
            self.n.write(addr, orig)
            return True
        except (NxError, OSError):
            return False

    def code_step(self):
        """Step（F11）：执行一条指令，遇到 bl/blr 钻进去（Breeze 的 Step）。"""
        self._code_one_step("step")

    def code_over(self):
        """Over（F10）：执行一条指令，遇到 bl/blr 当成一步跑过去（Breeze 的 Over）。"""
        self._code_one_step("over")

    def _code_one_step(self, kind):
        if not self._code_need():
            return
        self._code_disarm()
        n = self.n

        def job():
            return n.dbg_step() if kind == "step" else n.dbg_step_over()

        def done(pc):
            self._code_stopped(pc, "单步进入" if kind == "step" else "单步跳过")

        self.run(job, done, "单步…",
                 on_error=lambda m: self.status.config(text="× " + str(m).splitlines()[0]))

    def _code_stopped(self, pc, what):
        """停下来的统一收尾：状态栏 / 跳到那一行 / 填寄存器。"""
        if not pc:
            self.status.config(
                text="%s：没有回包（目标可能还在跑，按 F5 或点「看 PC」）" % what)
            self._code_state()
            return
        self.n.running = False
        msg = "%s：停在 %s（F5 继续 / F11 单步 / F10 跳过）" % (what, self._m(pc))
        self.status.config(text=msg)
        self.c_info.config(text=msg)
        self.code_show(pc)
        self.code_regs()
        self._code_state()

    def _code_state(self):
        """Debug 工具条右边的状态：running / STOPPED + 断点数（照 Breeze 的写法）。"""
        try:
            if not self.n:
                text = "未连接"
            elif getattr(self.n, "running", False):
                text = "running"
            else:
                text = "STOPPED"
            if self.c_breaks:
                text += "   |   %d 个断点" % len(self.c_breaks)
            self.c_state.config(text=text,
                                foreground="#b00020" if "STOPPED" in text else "#6b7684")
        except (AttributeError, tk.TclError):
            pass

    def code_stop(self):
        """Stop：拆掉全部断点并把游戏放行（Breeze 的 Stop = 停住的放行 + bp clear）。"""
        self.code_clear_breaks()

    def code_clear_breaks(self):
        """一键救援：把记着的断点全拆了，再把游戏放行。"""
        if not self._code_need():
            return
        self._code_disarm()
        n = self.n
        adds = sorted(self.c_breaks)
        if not adds:
            try:                         # Stop 就算没断点也要放行（Breeze: stop + bp clear）
                self.n.dbg_continue()
            except (NxError, OSError) as e:
                self.status.config(text="× %s" % str(e).splitlines()[0])
                return
            self.status.config(text="没有断点，已让游戏继续运行")
            self._code_state()
            return

        def job():
            if getattr(n, "running", False):
                n.dbg_stop()
            n._drain_packets(0.12)
            left = []
            for a in adds:
                r = ""
                for _ in range(3):
                    r = n._quiet_command("z0,%x,4" % a)
                    if r.startswith("OK"):
                        break
                    n._drain_packets(0.08)
                if r.startswith("OK"):
                    continue
                orig = self.c_break_orig.get(a)      # 换过连接：z0 无效，直接写回
                if orig:
                    try:
                        n.write(a, orig)
                        continue
                    except (NxError, OSError):
                        pass
                left.append(a)
            n.dbg_continue()
            return left

        def done(left):
            for a in adds:
                if a not in left:
                    self.c_breaks.discard(a)
            self.conf["breaks"] = sorted(self.c_breaks)
            save_conf(self.conf)
            self.code_show(self._code_base)
            for a in adds:
                if a not in left:
                    self.c_break_orig.pop(a, None)
            self._save_break_orig()
            if left:
                self.status.config(
                    text="还有 %d 个断点拆不掉（%s）——再点一次，还是不行就重启模拟器"
                         % (len(left), " ".join(self._m(a) for a in left[:3])))
            else:
                self.status.config(text="已拆掉全部断点，游戏继续运行")

        self.run(job, done, "拆断点…",
                 on_error=lambda m: self.status.config(text="× " + str(m).splitlines()[0]))

    def code_runto(self):
        cur = self.code_pick()
        if not cur or not self._code_need():
            return
        self._code_disarm()
        addr = cur[0]

        def job():
            return self.n.dbg_run_to(addr, 8.0)

        def done(pc):
            if pc:
                self.n.running = False
                msg = "已停在 %s，可按 F5 继续" % self._m(pc)
                self.status.config(text=msg)
                self.c_info.config(text=msg)
                self.code_show(pc)
                self.code_regs()
            else:
                self.status.config(text="8 秒内没执行到 %s（可能根本没走到）" % self._m(addr))

        self.run(job, done, "运行到 %s…" % self._m(addr),
                 on_error=lambda m: self.status.config(text="× " + str(m).splitlines()[0]))

    def code_continue(self):
        if not self._code_need():
            return
        try:
            self.n.dbg_continue()
        except (NxError, OSError) as e:
            self.status.config(text="× %s" % str(e).splitlines()[0])
            return
        self.status.config(text="已继续运行（断点命中会提示）")
        self._code_arm()
        self._code_state()

    # ---- 在代码里找字节（AOB）
    @staticmethod
    def _aob_regex(pat):
        pat = pat.replace(",", " ").strip()
        if not pat:
            raise ValueError("字节是空的")
        parts = []
        for tok in pat.split():
            if tok in ("??", "**", "?"):
                parts.append(b".")
                continue
            tok = tok.replace("0x", "").replace("0X", "")
            if len(tok) % 2 or any(c not in "0123456789abcdefABCDEF" for c in tok):
                raise ValueError(tok)
            parts.append(re.escape(bytes.fromhex(tok)))
        return re.compile(b"".join(parts), re.DOTALL)

    def _scan_aob(self, rx, limit=2000):
        n = self.n
        main = getattr(n, "main_addr", 0)
        regs = [r for r in (self.regions or [])
                if (r.perm & 4) and main <= r.addr < main + 0x8000000]
        out = []
        for r in regs:
            addr, tail = r.addr, b""
            while addr < r.end and len(out) < limit:
                k = min(0x100000, r.end - addr)
                data, err = n.read(addr, k)
                if err or not data:
                    addr += k
                    tail = b""
                    continue
                buf = tail + data
                base = addr - len(tail)
                for m in rx.finditer(buf):
                    at = base + m.start()
                    al = at & ~3                # 指令必须 4 字节对齐
                    i = al - base
                    word = (int.from_bytes(buf[i:i + 4], "little")
                            if 0 <= i and i + 4 <= len(buf) else None)
                    out.append([at, word])
                    if len(out) >= limit:
                        break
                tail = buf[-64:]
                addr += len(data)
        # 结果表要显示「这里是一条什么指令」：没带出来的补读一次
        for row in out[:600]:
            if row[1] is None:
                d, err = n.read(row[0] & ~3, 4)
                if not err and len(d) >= 4:
                    row[1] = struct.unpack("<I", d)[0]
        return out

    def code_find(self):
        if not self._can_watch():
            self.status.config(text="在代码里搜字节需要连接模拟器")
            return
        win = tk.Toplevel(self.root)
        win.title("在代码里搜字节（AOB）")
        self._dialog(win, "aob", "660x460")
        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=8, pady=(8, 4))
        ttk.Label(bar, text="字节").pack(side="left")
        ent = ttk.Entry(bar, width=42)
        ent.pack(side="left", padx=4)
        Tip(ent, "十六进制字节，空格分隔；?? = 任意字节。\n"
                 "例：48 8B ?? 05   或   00 00 80 D2")
        ttk.Button(bar, text="查找", width=6,
                   command=lambda: run()).pack(side="left")
        info = ttk.Label(win, text="在 main 的可执行段里搜（右键结果可做钩子）",
                         foreground="#6b7684")
        info.pack(anchor="w", padx=8)
        wrap = ttk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=8, pady=(4, 8))
        tree = ttk.Treeview(wrap, columns=("addr", "insn"), show="headings",
                            style="Grid.Treeview")
        tree.heading("addr", text="地址")
        tree.column("addr", width=150, anchor="w")
        tree.heading("insn", text="指令")
        tree.column("insn", width=440, anchor="w")
        attach_scroll(wrap, tree)

        def run():
            try:
                rx = self._aob_regex(ent.get())
            except ValueError as e:
                info.config(text="字节写法不对：%s" % e)
                return
            info.config(text="扫描中…")

            def done(rows):
                tree.delete(*tree.get_children())
                for a, w in rows:
                    insn = ""
                    if w is not None:
                        insn = disasm_one(struct.pack("<I", w), a & ~3)
                    if (a & 3) and insn:
                        insn += "    （命中不对齐，钩子做在 M+%X）" % (a & ~3)
                    tree.insert("", "end", values=(self._m(a), insn))
                info.config(text="找到 %d 处%s" % (len(rows),
                                                  "（只列前 2000）" if len(rows) >= 2000 else ""))

            self.run(lambda: self._scan_aob(rx), done, None,
                     on_error=lambda m: info.config(text="× " + str(m).splitlines()[0]))

        def cur_addr():
            sel = tree.selection()
            if not sel:
                return 0
            return self._addr_of(tree.item(sel[0], "values")[0])

        def jump(ev=None):
            a = cur_addr()
            if a:
                self.code_show(a)

        def mk_hook():
            a = cur_addr()
            if not a:
                info.config(text="先选一行")
                return
            self.aob_hook(a, ent.get().strip())

        def copy_addr():
            a = cur_addr()
            if a:
                self.copy_text(tree.item(tree.selection()[0], "values")[0])

        menu = tk.Menu(win, tearoff=0)
        menu.add_command(label="用这段字节做钩子…", command=mk_hook)
        menu.add_command(label="在代码调试页查看", command=jump)
        menu.add_separator()
        menu.add_command(label="复制地址", command=copy_addr)
        menu.add_command(label="复制这个字节模式",
                         command=lambda: self.copy_text(ent.get().strip()))

        def popup(ev):
            iid = tree.identify_row(ev.y)
            if not iid:
                return
            tree.selection_set(iid)
            menu.tk_popup(ev.x_root, ev.y_root)

        tree.bind("<Button-3>", popup)
        tree.bind("<Double-1>", jump)
        ent.bind("<Return>", lambda e: run())
        ent.focus_set()

    def aob_hook(self, addr, pat=""):
        """AOB 命中处直接做钩子：入口换成 b cave（指令要 4 字节对齐）。"""
        base = addr & ~3
        if base != addr:
            self.status.config(text="AOB 命中 M+%X 不对齐，按 M+%X 那条指令做钩子"
                               % (addr, base))
        self.hook_dialog(base, note=pat)

    def code_follow(self):
        """跳到这条指令指向的地方（b / bl / cbz 后面的 #0x…）。"""
        cur = self.code_pick()
        if not cur:
            return
        m = re.search(r"#(?:0x)?([0-9A-Fa-f]{4,})\s*$", cur[2])
        if not m:
            self.status.config(text="这条指令没有固定目标（寄存器间接跳转？）")
            return
        self.code_show(int(m.group(1), 16))

    # ---- Patch / Callers
    def code_patch(self):
        cur = self.code_pick()
        if not cur:
            self.status.config(text="先在代码调试页选一条指令")
            return
        addr, word_hex = cur[0], cur[1]
        try:
            word = int(word_hex, 16)
        except ValueError:
            return
        main = getattr(self.n, "main_addr", 0)
        PatchDialog(self, addr, addr - main, word)

    def _scan_callers(self, target):
        """扫 main 的代码段，找 b/bl 目标等于 target 的指令（不解码全部指令，只看 opcode）。"""
        n = self.n
        main = getattr(n, "main_addr", 0)
        regs = [r for r in (self.regions or [])
                if (r.perm & 4) and main <= r.addr < main + 0x8000000]
        out = []
        for r in regs:
            addr = r.addr
            while addr < r.end:
                k = min(0x100000, r.end - addr)
                data, err = n.read(addr, k)
                if err or not data:
                    addr += k
                    continue
                for i in range(len(data) // 4):
                    w = struct.unpack_from("<I", data, i * 4)[0]
                    op = w >> 26
                    if op != 0x25 and op != 0x05:      # bl / b
                        continue
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 0x4000000
                    if addr + i * 4 + imm * 4 == target:
                        out.append((addr + i * 4, "bl" if op == 0x25 else "b"))
                addr += len(data)
        return out

    def code_callers(self):
        cur = self.code_pick()
        if not cur or not self._can_watch():
            self.status.config(text="先在代码调试页选一个地址")
            return
        target = cur[0]

        def job():
            return self._scan_callers(target)

        def done(rows):
            self.status.config(text="%s 有 %d 处调用" % (self._m(target), len(rows)))
            self._show_callers(target, rows)

        self.run(job, done, "扫调用者…",
                 on_error=lambda m: self.status.config(text="× " + str(m).splitlines()[0]))

    def _show_callers(self, target, rows):
        win = tk.Toplevel(self.root)
        win.title("谁调用了 M+%X" % (target - getattr(self.n, "main_addr", 0)))
        self._dialog(win, "callers", "520x420")
        ttk.Label(win, text="共 %d 处（双击跳到那边）" % len(rows),
                  foreground="#6b7684", padding=(8, 6)).pack(anchor="w")
        wrap = ttk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        tree = ttk.Treeview(wrap, columns=("addr", "kind"), show="headings",
                            style="Grid.Treeview")
        for c, txt, w in (("addr", "指令地址", 200), ("kind", "类型", 80)):
            tree.heading(c, text=txt)
            tree.column(c, width=w, anchor="w")
        attach_scroll(wrap, tree)
        for a, kind in rows:
            tree.insert("", "end", values=(self._m(a), kind))
        tree.bind("<Double-1>", lambda e: (
            self.code_show(self._addr_of(tree.item(tree.selection()[0], "values")[0]))
            if tree.selection() else None))

    def _build_tabs(self):
        """自绘页签：只改颜色，不影响其它控件的系统主题。"""
        self._tab_pairs = []
        self._tab_off = set()
        for fr, text in ((self.t_search, "搜索数值"), (self.t_mem, "内存查看"),
                         (self.t_watch, "监视列表"), (self.t_ptr, "指针扫描"),
                         (self.t_xwatch, "读写追踪"),
                         (self.t_code, "代码调试"), (self.t_cheat, "金手指"),
                         (self.t_about, "关于")):
            self.nb.add(fr, text)
            outer = tk.Frame(self.tabbar, bg="#c7ccd1")
            outer.pack(side="left", fill="y", padx=(0, 2))
            lb = tk.Label(outer, text=text, font=("Microsoft YaHei UI", 9),
                          padx=15, pady=6, cursor="hand2", bd=0, bg=self._tab_bg)
            lb.pack(padx=(1, 1), pady=(1, 0), fill="both", expand=True)
            for w in (outer, lb):
                w.bind("<Button-1>", lambda e, f=fr: self._tab_click(f))
            self._tab_pairs.append((fr, outer, lb))
        self.nb.bind("<<NotebookTabChanged>>", lambda e: self._sync_tabs())
        self._refresh_tab_state()
        self._sync_tabs()

    def _tab_click(self, fr):
        if fr in self._tab_off:
            name = "读写追踪" if fr is self.t_xwatch else "代码调试"
            self.status.config(text="「%s」要连接模拟器才能用：实机 Noexes 拿不到 PC / 寄存器" % name)
            return
        self.nb.select(fr)

    def _can_watch(self):
        """谁能读写了这个地址，只有模拟器后端做得到。"""
        return bool(self.n) and bool(getattr(self.n, "watch_supported", lambda: False)())

    def _refresh_tab_state(self):
        """读写追踪 / 代码调试只在模拟器连上时可用，其余时候点不动。"""
        off = set() if self._can_watch() else {self.t_xwatch, self.t_code}
        self._tab_off = off
        for fr, outer, lb in getattr(self, "_tab_pairs", []):
            if fr in off:
                lb.config(fg="#aeb6bf", cursor="arrow")
                outer.config(cursor="arrow")
            else:
                lb.config(fg="#333333", cursor="hand2")
                outer.config(cursor="hand2")
        if self.t_xwatch in off and self.nb.select() == str(self.t_xwatch):
            self.nb.select(self.t_mem)
        if self.t_code in off and self.nb.select() == str(self.t_code):
            self.nb.select(self.t_mem)
        self._sync_tabs()

    def _sync_tabs(self):
        cur = self.nb.select()
        if cur != str(self.t_code):
            self._code_disarm()            # 离开代码调试页就别等断点了，免得抢包
        if cur == str(self.t_cheat) and not self.bid and self.n \
                and not getattr(self, "_bid_busy", False):
            self.root.after(80, self._bid_scan)      # 切到 金手指页时补读一次
        for fr, outer, lb in getattr(self, "_tab_pairs", []):
            off = fr in getattr(self, "_tab_off", ())
            if str(fr) == cur:
                outer.config(bg="#d81b5f")
                lb.config(bg=TAB_PINK, fg="#FFFFFF",
                          font=("Microsoft YaHei UI", 9, "bold"))
            else:
                outer.config(bg="#c7ccd1")
                lb.config(bg=self._tab_bg, fg="#aeb6bf" if off else "#333333",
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
            "这是用 Python 写的 Switch 内存搜索工具，实机走 Noexes，模拟器直接读内存镜像",
            "在作者 tomvita 的 Breeze Studio 的代码下得到了很多启发",
            "我整合了 Noexes、PointerSearcher-SE、Breeze Studio 三个能组合的实用功能",
            "支持：实机（Noexes 1.1.159）/ 模拟器（eden / yuzu / lichii 等，要开 GDB Stub）",
        ]
        for line in body:
            tk.Label(f, text=line, font=("Microsoft YaHei UI", 10), bg=bg,
                     justify="center", anchor="center",
                     wraplength=580).pack(fill="x", pady=3)

        pic = self._about_pic(resource_path(os.path.join("img", "img.png")), 170)
        if pic:
            self._about_img = pic          # 防止被回收
            tk.Label(f, image=pic, bg=bg, bd=0).place(relx=1.0, x=-28, y=52, anchor="ne")

        logo = self._about_pic(resource_path(os.path.join("img", "app.png")), 170,
                               circle=False)
        if logo:
            self._about_logo = logo        # 防止被回收
            tk.Label(f, image=logo, bg=bg, bd=0).place(relx=0.0, x=28, y=52, anchor="nw")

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

    def _about_pic(self, path, want=170, circle=True):
        """读图片：circle=True 裁成圆形（头像），False 只等比缩放（图标）；没装 Pillow 就退回方形缩图。"""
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
        if not circle:
            im.thumbnail((want, want), Image.LANCZOS)
            return ImageTk.PhotoImage(im)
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
        Tip(self.p_depth, "最多往回跳几层（一个指针里最多几跳）")

        # 每节点候选数（= PS-SE 的 Offset Num）。Breeze 的 ptrscan 没有这个参数，
        # 只用「每层节点上限」；要不要在模拟器上也启用由 EMU_OFFSETNUM 控制
        self.num_box = ttk.Frame(row)
        ttk.Label(self.num_box, text="候选(Offset Num)").pack(side="left", padx=(8, 2))
        self.p_num = ttk.Entry(self.num_box, width=4)
        self.p_num.insert(0, str(conf.get("num", PTR_NUM)))
        self.p_num.pack(side="left")
        Tip(self.p_num, "每个节点只保留最近的几条候选源（PS-SE 的 Offset Num）。\n"
                        "设 1 = 只留最近的一条（链少但快）；设大些结果更多也更慢。")

        for txt, key, dflt, w, tip in (
                ("范围(Max Offset)", "range", PTR_RANGE, 7,
                 "每一跳允许的最大偏移，= PS-SE 的 Offset Range（Breeze 的 search_range）。"
                 "指针断在这里就加大；窄了找不到，宽了变慢"),
                ("结果数量(Max Chains)", "chains", PTR_CHAINS, 5,
                 "最多显示多少个指针；到数量就停")):
            lbl = ttk.Label(row, text=txt)
            lbl.pack(side="left", padx=(8, 2))
            e = ttk.Entry(row, width=w)
            v = conf.get(key, dflt)
            e.insert(0, "%X" % v if key in ("range", "last") else str(v))
            e.pack(side="left")
            setattr(self, "p_" + key, e)
            Tip(e, tip)
            self._ptr_lbls = getattr(self, "_ptr_lbls", {})
            self._ptr_lbls[key] = lbl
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
        Tip(self.b_psearch, "没索引会自动抓一次（约 10 秒）；按你填的参数搜")
        self.b_pstop = ttk.Button(row2, text="停止", width=6, command=self.ptr_stop_now)
        self.b_pstop.pack(side="left", padx=4)
        ttk.Button(row2, text="清空", width=6, command=self.ptr_clear).pack(side="left")
        self.b_pverify = ttk.Button(row2, text="刷新落地", command=self.ptr_verify)
        self.b_pverify.pack(side="left", padx=(8, 0))
        Tip(self.b_pverify, "用现在的内存把每个指针再走一遍，刷新落地地址和值（搜索后会自动做）")
        b_drop = ttk.Button(row2, text="删除无效", width=9,
                            command=self.ptr_drop_invalid)
        b_drop.pack(side="left", padx=(4, 0))
        Tip(b_drop, "把走不通（落地地址为空 / 状态×）的指针从结果里删掉；先点「刷新落地」再点它")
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
        Tip(b_step, "把当前这层展开一层，新指针直接进结果表")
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
        self.f_hex = tk.BooleanVar(value=bool(conf.get("fhex", True)))
        self.f_hex_chk = ttk.Checkbutton(frow, text="HEX", variable=self.f_hex)
        self.f_hex_chk.pack(side="left", padx=(4, 0))
        Tip(self.f_hex_chk, "勾上 = 过滤值按十六进制解析（FF = 255）；不勾 = 十进制；\n"
                            "不管勾没勾，写成 0x 开头都按十六进制")
        self.f_type = ttk.Combobox(frow, values=list(TYPES), width=9, state="readonly")
        self.f_type.set(conf.get("ftype") or "4 字节")
        self.f_type.pack(side="left", padx=(4, 0))
        self.f_type.bind("<<ComboboxSelected>>", lambda e: self._ftype_sync())
        Tip(self.f_type, "按这个宽度读落地地址处的值来比较；浮点类型按小数解析，不看 HEX")
        self._ftype_sync()
        self.f_chk_prefix = tk.BooleanVar(value=False)
        ttk.Checkbutton(frow, text="基址", variable=self.f_chk_prefix).pack(side="left", padx=(10, 2))
        self.f_prefix = ttk.Entry(frow, width=26)
        self.f_prefix.pack(side="left")
        Tip(self.f_prefix, "只保留开头相同的指针，例：main+041F8688 或 [main+041F8688]+4AD0")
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
        attach_scroll(wrap, self.ptr_tree)
        self.ptr_tree.bind("<Double-1>", lambda e: self.ptr_jump())
        self.ptr_tree.bind("<Button-3>", self.ptr_popup)

        bottom = ttk.Frame(f)
        bottom.pack(fill="x", pady=(4, 0))
        self.ptr_count = ttk.Label(bottom, text="共 0 个指针")
        self.ptr_count.pack(side="left")
        self.ptr_level_lbl = ttk.Label(bottom, text="")
        self.ptr_level_lbl.pack(side="left", padx=12)

        self.ptr_menu = tk.Menu(self.root, tearoff=0)
        self.ptr_menu.add_command(label="跳转到内存", command=self.ptr_jump)
        self.ptr_menu.add_command(label="复制指针表达式", command=self.ptr_copy_chain)
        self.ptr_menu.add_command(label="添加到监视列表", command=self.ptr_to_watch)
        self.ptr_menu.add_command(label="制作金手指…", command=self.ptr_to_cheat)
        self.ptr_menu.add_command(label="读写追踪这个地址",
                                  command=self.who_from_ptr, state="disabled")
        self.ptr_menu.add_separator()
        self.ptr_menu.add_command(label="删除该行", command=self.ptr_del)

    # ---- 金手指页（纯本地转换，不需要连 Switch）
    def _build_cheats(self):
        f = self.t_cheat

        row = ttk.Frame(f)
        row.pack(fill="x")
        b_add = ttk.Button(row, text="新建金手指…", command=self.cheat_add)
        b_add.pack(side="left")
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
        self.c_bid = ttk.Label(row, text="BID -", foreground="#6b7684")
        self.c_bid.pack(side="left", padx=8)

        body = ttk.Frame(f)
        body.pack(fill="both", expand=True, pady=(6, 0))

        left = ttk.Frame(body, width=320)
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
        attach_scroll(left, self.cheat_tree)
        self.cheat_tree.bind("<<TreeviewSelect>>", lambda e: self.cheat_load())
        self.cheat_tree.bind("<Button-1>", self.cheat_click, add="+")

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))
        panes = ttk.Frame(right)
        panes.pack(fill="both", expand=True, pady=(4, 0))
        panes.rowconfigure(0, weight=1)
        panes.columnconfigure(0, minsize=270, weight=0)
        panes.columnconfigure(1, weight=1)

        edit_box = ttk.Frame(panes, width=270)
        edit_box.grid(row=0, column=0, sticky="nsew")
        edit_box.grid_propagate(False)
        edit_head = ttk.Frame(edit_box)
        edit_head.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Button(edit_head, text="添加金手指",
                   command=self.cheat_add_from_editor).pack(side="left")
        b_keys = ttk.Button(edit_head, text="添加按键",
                            command=self.cheat_keys_apply)
        b_keys.pack(side="left", padx=(3, 0))
        Tip(b_keys, "先在代码框里选中几行（不选就是整条），再点这里勾按键组合；"
                    "确认后会在选中行外包一层 8xxxxxxx … 20000000")
        ttk.Button(edit_head, text="应用修改",
                   command=self.cheat_apply).pack(side="left", padx=(3, 0))

        self.cheat_text = tk.Text(edit_box, wrap="none", width=34, height=18,
                                  font=("Microsoft YaHei UI", 9),
                                  undo=True, borderwidth=1, relief="solid")
        vsb_t = thin_sb(edit_box, "vertical", self.cheat_text.yview)
        hsb_t = self._hsb_t = thin_sb(edit_box, "horizontal",
                                      self.cheat_text.xview)
        self.cheat_text.configure(yscrollcommand=vsb_t.set,
                                  xscrollcommand=self._on_text_xscroll)
        self.cheat_text.grid(row=1, column=0, sticky="nsew")
        vsb_t.grid(row=1, column=1, sticky="ns")
        hsb_t.grid(row=2, column=0, sticky="ew")
        hsb_t.grid_remove()              # 默认不占位：某行超宽才显示
        edit_box.rowconfigure(1, weight=1)
        edit_box.columnconfigure(0, weight=1)

        exp_box = ttk.Frame(panes, width=520)
        exp_box.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        exp_box.grid_propagate(False)
        self.c_expl = ttk.Treeview(exp_box, columns=("code", "desc"),
                                   show="headings", style="Expl.Treeview")
        self.c_expl.heading("code", text="代码")
        self.c_expl.column("code", width=270, minwidth=160, anchor="w",
                           stretch=False)
        self.c_expl.heading("desc", text="说明")
        self.c_expl.column("desc", width=1000, minwidth=120, anchor="w",
                           stretch=False)
        self.c_expl.tag_configure("odd", background="#FFF0F3")
        vsb = thin_sb(exp_box, "vertical", self.c_expl.yview)
        hsb = thin_sb(exp_box, "horizontal", self.c_expl.xview)
        self.c_expl.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.c_expl.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        self._expl_vsb = vsb
        exp_box.rowconfigure(0, weight=1)
        exp_box.columnconfigure(0, weight=1)

        self.c_expl.bind("<<TreeviewSelect>>", self._cheat_expl_selected)
        self._expl_sel = None
        self.expl_menu = tk.Menu(self.root, tearoff=0)
        self.expl_menu.add_command(label="跳转到内存查看", command=self._expl_goto)
        self.c_expl.bind("<Button-3>", self._expl_popup)
        self.cheat_text.bind("<KeyRelease>", self._cheat_explain_soon)
        self.cheat_text.bind("<<Paste>>",
                             lambda e: self.root.after(30, self._cheat_explain_now))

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

    def _cheat_hold_start(self):
        """勾选后开始定时重写（锁值）。"""
        if getattr(self, "_cheat_hold_job", None):
            return
        self._cheat_hold_job = self.root.after(CHEAT_HOLD_MS, self._cheat_hold_tick)

    def _cheat_hold_stop(self):
        job = getattr(self, "_cheat_hold_job", None)
        if job:
            try:
                self.root.after_cancel(job)
            except (tk.TclError, ValueError):
                pass
        self._cheat_hold_job = None

    def _cheat_hold_tick(self):
        """每 CHEAT_HOLD_MS 把启用中的金手指重写一遍；写的时候不转后台线程，
        因为一条金手指通常只有 1~3 处写入（模拟器锥毫秒，实机一个来回）。"""
        self._cheat_hold_job = None
        if not self.n:
            return
        acts = [c for c in self.cheats if c.get("on")]
        if not acts:
            return
        if getattr(self, "_cheat_hold_busy", False):
            self._cheat_hold_job = self.root.after(CHEAT_HOLD_MS, self._cheat_hold_tick)
            return
        self._cheat_hold_busy = True
        n = self.n

        def job():
            try:
                for c in acts:
                    if not c.get("on"):        # 刚好被取消勾选
                        continue
                    writes = cheat_writes(c["lines"], n.read,
                                          getattr(n, "main_addr", 0),
                                          getattr(n, "heap_addr", 0))
                    for addr, size, value in writes:
                        n.write(addr, pack(value, size))
            except (NxError, OSError, ValueError):
                pass
            finally:
                self._cheat_hold_busy = False

        threading.Thread(target=job, daemon=True).start()
        self._cheat_hold_job = self.root.after(CHEAT_HOLD_MS, self._cheat_hold_tick)

    def _is_code_addr(self, addr):
        """这个地址在不在代码段（ASM 钩子 / 补丁的目标）。"""
        fn = getattr(self.n, "_in_code", None)
        if callable(fn):
            try:
                return bool(fn(addr, 4))
            except (TypeError, AttributeError):
                pass
        for r in (self.regions or []):
            if (r.perm & 4) and r.addr <= addr < r.end:
                return True
        return False

    def cheat_toggle(self, i):
        c = self.cheats[i]
        if not self.n:
            messagebox.showinfo("金手指", "先连接 Switch，才能临时测试这条金手指")
            return
        if c.get("on"):
            saved = list(c.get("saved") or [])
            c["on"] = False        # 先停锁，免得锁值线程把刚还原的值又写回去
            self.cheat_render()
            if not any(x.get("on") for x in self.cheats):
                self._cheat_hold_stop()

            def job():
                _cheat_restore(self.n, saved)
                return len(saved)

            def done(n):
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

            def done(r):
                saved, writes = r
                c["on"] = True
                c["saved"] = saved
                self.cheat_render()
                if writes and all(self._is_code_addr(a) for a, _s, _v in writes):
                    # ASM 钩子 / 代码补丁：写一次就够，每 300 ms 重写只会让游戏抖
                    self.status.config(
                        text="已启用 %s（代码补丁，%d 处写入；取消勾选还原原字节）"
                             % (c["name"], len(saved)))
                else:
                    self._cheat_hold_start()
                    self.status.config(
                        text="已锁定 %s（%d 处写入，每 %.1f 秒重写一次），取消勾选还原"
                             % (c["name"], len(saved), CHEAT_HOLD_MS / 1000.0))
            self.run(job, done, "应用 %s…" % c["name"],
                     on_error=lambda m: messagebox.showerror("应用", m))

    def cheat_load(self):
        i = self._cheat_pick()
        if i is None:
            self._cheat_clear_editor()
            return
        self.cheat_sel = i
        c = self.cheats[i]
        # 旧数据里可能多存了一行 [标题]：显示时剔掉，只留条目自己的那个
        body = [l for l in c["lines"]
                if not (l.strip().startswith("[") and l.strip().endswith("]"))]
        self.cheat_text.delete("1.0", "end")
        self.cheat_text.insert("1.0", "[%s]\n%s" % (c["name"], "\n".join(body)))
        self.cheat_tree.see(str(i))
        self._cheat_addrs = {}
        self._cheat_explain_now()
        self.root.after(60, self._cheat_auto_walk)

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
        self._cheat_explain_now()

    def _cheat_resolver(self):
        """把 main/heap 偏移换成当前游戏的真实地址；没连接就返回 None。"""
        n = getattr(self, "n", None)
        if not n:
            return None
        main = getattr(n, "main_addr", 0) or 0
        heap = getattr(n, "heap_addr", 0) or 0
        if not (main or heap):
            return None

        def res(mem, off):
            if mem == 0 and main:
                return main + off
            if mem == 1 and heap:
                return heap + off
            return None
        return res

    def _on_text_xscroll(self, first, last):
        """输入框里真有行超出宽度时才显示下面那条横向滚动条。"""
        hsb = getattr(self, "_hsb_t", None)
        if hsb is None:
            return
        try:
            need = float(last) - float(first) < 0.999
        except (TypeError, ValueError):
            need = False
        try:
            shown = hsb.winfo_ismapped()
            if need and not shown:
                hsb.grid()
            elif not need and shown:
                hsb.grid_remove()
        except tk.TclError:
            pass

    def _align_expl(self):
        """解读表行高跟输入框一致，并把第 1 行摆到同一条水平线上。"""
        try:
            head = self.cheat_text.master.winfo_children()[0]
            kids = self.c_expl.get_children()
            if not kids:
                return
            d = self.cheat_text.dlineinfo("1.0")
            if d:                                   # 先按当前字体把行高对齐
                ttk.Style(self.root).configure("Expl.Treeview",
                                               rowheight=max(12, d[3]))
                self.c_expl.update_idletasks()
            b = self.c_expl.bbox(kids[0])
            if not b:
                return
            pad = max(0, head.winfo_height() + (d[1] if d else 0) - b[1])
            self.c_expl.grid_configure(pady=(pad, 0))
            self._expl_vsb.grid_configure(pady=(pad, 0))
        except (tk.TclError, IndexError, AttributeError):
            pass

    def _expl_popup(self, ev):
        iid = self.c_expl.identify_row(ev.y)
        if not iid:
            return
        addr = getattr(self, "_expl_addr", {}).get(iid)
        self._expl_sel = iid
        self.expl_menu.entryconfig(0, state="normal" if addr else "disabled")
        if addr:
            self.c_expl.selection_set(iid)
        self.expl_menu.tk_popup(ev.x_root, ev.y_root)

    def _expl_goto(self):
        addr = getattr(self, "_expl_addr", {}).get(getattr(self, "_expl_sel", None))
        if not addr:
            return
        self.nb.select(self.t_mem)
        self.goto_addr(addr)

    def _cheat_expl_selected(self, ev=None):
        """点一行：状态栏显示完整说明（列宽放不下时也能看全）。"""
        sel = self.c_expl.selection()
        if not sel:
            return
        try:
            code, desc = self.c_expl.item(sel[0], "values")
        except (ValueError, tk.TclError):
            return
        self.status.config(text="%s → %s" % (code, desc))

    def _cheat_explain_soon(self, ev=None):
        """打字时延迟 180ms 再刷新，别每个按键都重算。"""
        self._cheat_addrs = {}
        try:
            if getattr(self, "_expl_after", None):
                self.root.after_cancel(self._expl_after)
        except (tk.TclError, ValueError):
            pass
        self._expl_after = self.root.after(180, self._cheat_explain_now)
        try:
            if getattr(self, "_walk_after", None):
                self.root.after_cancel(self._walk_after)
        except (tk.TclError, ValueError):
            pass
        self._walk_after = self.root.after(260, self._cheat_auto_walk)

    def _cheat_is_code(self, addr):
        """这个地址是不是代码段（用来决定写入值要不要当指令反汇编）。"""
        n = getattr(self, "n", None)
        if not n:
            return False
        now = time.time()
        cache = getattr(self, "_code_cache", None)
        if cache is None or now - cache[0] > 10:
            try:
                cache = (now, [(r.addr, r.end) for r in n.all_regions()
                               if getattr(r, "perm", 0) & 4])
            except Exception:                       # noqa: BLE001
                return False
            self._code_cache = cache
        return any(a <= addr < b for a, b in cache[1])

    def cheat_keys_apply(self):
        """给代码框里选中的几行套「按住组合才生效」；没选就是整条。"""
        try:
            name, lines = self._parse_editor(self.cheat_text.get("1.0", "end"))
        except ValueError as e:
            self.status.config(text="× " + str(e))
            return
        if not lines:
            self.status.config(text="代码框里还没有内容")
            return
        i0, i1 = 0, len(lines) - 1
        rng = self.cheat_text.tag_ranges("sel")
        if rng:
            a = int(str(rng[0]).split(".")[0]) - 2      # 第 1 行是 [名称]
            b = int(str(rng[1]).split(".")[0]) - 2
            i0 = max(0, min(a, len(lines) - 1))
            i1 = max(i0, min(b, len(lines) - 1))
        mask = KeyDialog(self.root).show()
        if mask is None:
            return
        block = lines[i0:i1 + 1]
        if block and int(block[0].split()[0], 16) >> 28 == 0x8:
            block = block[1:]                            # 已有按键条件先剥掉
        if block and int(block[-1].split()[-1], 16) == 0x20000000:
            block = block[:-1]
        if mask:
            new = (lines[:i0] + ["%08X" % (0x80000000 | mask)] + block
                   + ["20000000"] + lines[i1 + 1:])
        else:
            # 取消：把包住选中范围的那个 8x 和它的 20000000 都删掉
            new = list(lines)
            k = i0
            while k >= 0 and int(new[k].split()[0], 16) >> 28 != 0x8:
                k -= 1
            if k >= 0:
                del new[k]
                j = k
                while j < len(new) and int(new[j].split()[-1], 16) != 0x20000000:
                    j += 1
                if j < len(new):
                    del new[j]
        self._cheat_put_lines(name, new)
        self.status.config(
            text=("已套按键 %s，第 %d~%d 行" % (KeyDialog.label(mask), i0 + 1, i1 + 1))
            if mask else "已去掉按键条件")

    def _cheat_put_lines(self, name, lines):
        """把改好的代码写回编辑框，有选中条目就一起更新。"""
        i = self._cheat_pick()
        if i is not None:
            self.cheats[i] = {"name": name or self.cheats[i]["name"],
                              "lines": lines,
                              "on": self.cheats[i].get("on", False)}
            self.cheat_sel = i
            name = self.cheats[i]["name"]
            self.cheat_render()
        self.cheat_text.delete("1.0", "end")
        self.cheat_text.insert("1.0", "[%s]\n%s" % (name or "金手指",
                                                    "\n".join(lines)))
        self._cheat_addrs = {}
        self._cheat_explain_now()
        self.root.after(60, self._cheat_auto_walk)

    def _cheat_auto_walk(self):
        """载入一条金手指后，自动按当前内存把链走一遍，把地址补进说明。"""
        self._cheat_addrs = {}
        n = getattr(self, "n", None)
        if not n:
            return
        main = getattr(n, "main_addr", 0) or 0
        heap = getattr(n, "heap_addr", 0) or 0
        if not (main or heap):
            return
        text = self.cheat_text.get("1.0", "end")

        def job():
            try:
                return text, trace_cheat_text(text, lambda a, w: n.read(a, w),
                                              main, heap)
            except Exception:                       # noqa: BLE001
                return text, {}

        def done(r):
            t0, amap = r
            if self.cheat_text.get("1.0", "end") != t0:
                return                              # 期间又改了，结果作废
            self._cheat_addrs = amap or {}
            self._cheat_explain_now()

        self.run(job, done, None)

    def _cheat_explain_now(self):
        self._expl_after = None
        tree = getattr(self, "c_expl", None)
        if tree is None:
            return
        try:
            text = self.cheat_text.get("1.0", "end")
        except tk.TclError:
            return
        tree.delete(*tree.get_children())
        self._expl_addr = {}
        for ln, code, desc in explain_cheats_text(
                text, self._cheat_resolver(),
                getattr(self, "_cheat_addrs", None), self._cheat_is_code):
            iid = str(ln)
            tree.insert("", "end", iid=iid, values=(code, desc))
            a = (getattr(self, "_cheat_addrs", None) or {}).get(ln)
            if a is None:
                words = [int(p, 16) for p in code.split()
                         if len(p) == 8 and all(c in "0123456789abcdefABCDEF"
                                                for c in p)]
                if words:
                    a = abs_of_words(words, self._cheat_resolver())
            if a:
                self._expl_addr[iid] = a
        self.root.after_idle(self._align_expl)

    def cheat_add_from_editor(self):
        """把右框里手写的内容作为**新的一条**加到左边；加完清空，方便接着写下一条。"""
        try:
            name, lines = self._parse_editor(self.cheat_text.get("1.0", "end"))
        except ValueError as e:
            messagebox.showerror("金手指", str(e))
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
            messagebox.showinfo("金手指", "先在左边选一条")
            return
        if self.cheats[i].get("on"):
            messagebox.showinfo("金手指", "这条正在临时启用中，先取消勾选（还原）再改")
            return
        try:
            name, lines = self._parse_editor(self.cheat_text.get("1.0", "end"))
        except ValueError as e:
            messagebox.showerror("金手指", str(e))
            return
        if not lines:
            messagebox.showerror("金手指", "代码不能是空的")
            return
        name = name or self.cheats[i]["name"]
        self.cheats[i] = {"name": name, "lines": lines}
        self.cheat_sel = i
        self.cheat_render()
        self._cheat_explain_now()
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
        self.run(self.find_bid, self._bid_scan_done, None,
                 on_error=lambda m: self._bid_scan_done(""))

    def _bid_scan_done(self, bid):
        self._bid_busy = False
        self._bid_done(bid)

    def copy_text(self, text):
        """复制到系统剪贴板（关掉客户端后照样能粘）。"""
        if copy_to_clipboard(text):
            return True
        try:                      # 兜底：至少本进程里能粘
            self.root.clipboard_clear()
            self.root.clipboard_append(str(text))
            self.root.update()
            return True
        except tk.TclError:
            return False

    def _bid_done(self, bid):
        # Atmosphere 的文件名只用 build-id 的**前 8 字节**（= 16 位十六进制），
        # note 里那 20 字节的后 4 字节不进文件名。
        bid = (bid or "").upper()
        self.bid = bid[:16]
        label = getattr(self, "c_bid", None)
        if label is not None:
            label.config(text=("BID " + self.bid) if self.bid else "BID -")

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
        addr = self._hit_sel_addr()
        if not addr:
            return
        self.watch_add_addr(addr, self.vtype.get())

    def hit_to_cheat(self):
        """搜索结果右键 → 制作金手指。"""
        addr = self._hit_sel_addr()
        if not addr:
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

    def who_from_mem(self):
        a = self.sel or self.cur
        if not a:
            self.status.config(text="先在内存里点一个字节，或先跳转")
            return
        self.who_watched(a)

    def who_from_hit(self):
        addr = self._hit_sel_addr()
        if not addr:
            return
        self.who_watched(addr)

    def who_from_watch(self):
        it = self._watch_sel()
        if not it or not it.get("addr"):
            self.status.config(text="这一项还没解析出地址，先点「刷新」")
            return
        self.who_watched(it["addr"])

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
        self.copy_text(text)
        self.status.config(text="已复制 %s 的 %d 行" % (c["name"], len(c["lines"])))

    def cheat_del(self):
        i = self._cheat_pick()
        if i is None:
            return
        if self.cheats[i].get("on"):
            messagebox.showinfo("金手指", "这条正在临时启用中，先取消勾选（还原）再删")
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
            messagebox.showinfo("金手指", "还有临时启用的条目，先全部取消勾选")
            return
        if self.cheats and not messagebox.askyesno("金手指", "清空全部 %d 条？" % len(self.cheats)):
            return
        self.cheats = []
        self.cheat_sel = None
        self._cheat_clear_editor()
        self.cheat_render()
        self.status.config(text="已清空")

    def cheat_export(self, _tries=0):
        if not self.cheats:
            messagebox.showinfo("金手指", "列表是空的")
            return
        if not self.bid and self.n:
            if getattr(self, "_bid_busy", False):
                if _tries < 40:                # 后台那次还在读，等它读完再弹保存框
                    self.root.after(250, lambda: self.cheat_export(_tries + 1))
                    return
            else:
                self._bid_busy = True
                self.run(self.find_bid, self._export_after_bid, None,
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
        p["emu"] = bool(getattr(self.n, "is_emu", False))   # 模拟器不用 OffsetNum
        p["all"] = bool(self.p_all.get())
        if p["all"]:
            p["chains"] = 0          # 0 = 不限
        return p

    def _ptr_params_ok(self):
        """取指针参数；填错就弹框并返回 None（5 处调用共用）。"""
        try:
            return self.ptr_params()
        except ValueError as e:
            messagebox.showerror("参数", str(e))
            return None

    def ptr_save_params(self):
        self.conf["ptr"] = {"depth": int(self.p_depth.get() or PTR_DEPTH),
                            "range": int(self.p_range.get() or "%X" % PTR_RANGE, 16),
                            "num": int(self.p_num.get() or PTR_NUM),
                            "chains": int(self.p_chains.get() or PTR_CHAINS),
                            "all": bool(self.p_all.get()),
                            "budget": int(self.p_budget.get() or PTR_BUDGET),
                            "type": self.p_type.get(),
                            "ftype": self.f_type.get(),
                            "fhex": bool(self.f_hex.get())}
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
        self.ptr_info_set("正在抓取指针…")
        self.status.config(text="正在抓取指针…")
        t0 = time.time()

        def tick():
            if not self.ptr_busy:
                return
            self.ptr_info_set("正在抓取指针… %.0f 秒" % (time.time() - t0))
            self.root.after(500, tick)

        self.root.after(500, tick)

        def job():
            # 抓指针对不需要停游戏：FastNx 是 ReadProcessMemory 直读，游戏照跑；
            # 只有走 GDB 包读的后端（实机 / GDB 兜底）才需要先暂停。
            pause = bool(getattr(self.n, "pause_for_dump", True))
            was = self.n.running
            if was and pause:
                self.n.pause()
            src, dst = array("Q"), array("Q")
            mark = {"n": 0, "t": 0.0}

            def on_block(block, phase):
                k = len(block) - (len(block) % 16)
                if k:
                    vals = array("Q")
                    vals.frombytes(block[:k])
                    src.extend(vals[0::2])
                    dst.extend(vals[1::2])
                mark["n"] += k
                now = time.time()
                if now - mark["t"] >= 0.2:      # 限流：不然上千次标签重绘就把时间吃光了
                    mark["t"] = now
                    self.q.put(("status", "抓取 %s：%.1f MB，%d 对"
                                % ("main" if phase == 0 else "heap",
                                   mark["n"] / 1048576.0, len(dst))))

            try:
                main_s, main_e, heap_s, heap_e, total, rc = self.n.dump_ptr(
                    on_block, stop=lambda: self.ptr_stop)
            finally:
                if was and pause:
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
            extra = getattr(self.n, "last_dump_note", "")
            if extra:
                note += "  " + extra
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
        # range 存用户填的值（载入时原样填回去），used 存实际用的范围（填得比 0x800 小时会抬到 0x800）
        head = ("# scan %s target=%X depth=%d range=%X last=%X num=%d main=%X count=%d used=%X\n"
                % (time.strftime("%Y-%m-%d %H:%M:%S"), p["target"], p["depth"],
                   p.get("range", rng), last, p.get("num", 0), main, len(chains), rng))
        try:
            with open(self._ptr_file(), "a", encoding="utf-8") as fp:
                fp.write(head)
                for base, offs in chains:
                    fp.write(chain_text(base, offs) + "\n")
                fp.write("\n")
        except OSError as e:
            self.status.config(text="× 保存搜索历史失败：%s" % e)

    def _dialog(self, win, key, default=None, fit=False):
        """所有弹窗统一入口：位置和大小都记进 config.json 的 winpos.<key>。

        第一次摆在主窗口正中；以后按「相对主窗口的偏移」还原（主窗口挪了弹窗跟着挪），
        偏移跑到屏幕外（拔副屏 / 改分辨率）就重新居中。
        fit=True：不读上次记的尺寸，每次都用 default（内容变了也能自己适配）。
        """
        root = self.root
        pos = self.conf.get("winpos")
        if not isinstance(pos, dict):
            pos = self.conf["winpos"] = {}
        saved = pos.get(key) or self.conf.get(key) or {}   # 兼容旧版写在外层的
        if isinstance(saved, str):                          # 旧版只存了尺寸字符串
            saved = {"size": saved.split("+")[0]}
        size = default if fit else (saved.get("size") or default)
        if size:
            try:
                w, h = [int(v) for v in str(size).lower().split("x")]
            except ValueError:
                w, h = 900, 600
        else:                    # 没给尺寸就用它自己的请求尺寸（自动排版的小窗）
            win.update_idletasks()
            w, h = win.winfo_reqwidth(), win.winfo_reqheight()
        win.transient(root)
        win.geometry("%dx%d" % (w, h))
        dx, dy = saved.get("dx"), saved.get("dy")
        usable = isinstance(dx, int) and isinstance(dy, int)
        if usable:            # 记住的位置得还在屏幕里，不然等于弹到看不见的地方
            rx, ry, _rw, _rh = root_rect(root)
            usable = (-w + 80 < rx + dx < root.winfo_screenwidth() - 80
                      and -32 < ry + dy < root.winfo_screenheight() - 80)

        def put():
            """摆位：记住的偏移优先，否则主窗口正中；映射后再对一次补边框。"""
            try:
                if not win.winfo_exists():
                    return
                bx, by, bw, bh = root_rect(root)
                if usable:
                    place_at(win, bx + dx, by + dy)
                else:
                    place_at(win, bx + max(0, (bw - w) // 2),
                             by + max(0, (bh - h) // 2))
            except tk.TclError:
                pass

        put()
        win.after(40, put)

        def save():
            try:              # 用客户区坐标存，和 put() 的换算保持同一套基准
                x, y = win.winfo_rootx(), win.winfo_rooty()
                ww, hh = win.winfo_width(), win.winfo_height()
                bx, by, _bw, _bh = root_rect(self.root)
                pos[key] = {"size": "%dx%d" % (ww, hh),
                            "dx": x - bx, "dy": y - by}
                save_conf(self.conf)
            except (tk.TclError, ValueError):
                pass

        def on_cfg(ev):
            if ev.widget is not win:
                return
            job = getattr(win, "_geo_job", None)
            if job:
                try:
                    win.after_cancel(job)
                except (tk.TclError, ValueError):
                    pass
            try:
                win._geo_job = win.after(600, save)      # 拖完停手 0.6 秒才落盘
            except tk.TclError:
                pass

        win.bind("<Configure>", on_cfg, add="+")
        win.bind("<ButtonRelease-1>", lambda e: save() if e.widget is win else None,
                 add="+")      # 拖/拉一下松手就存，不等 debounce
        win.bind("<Destroy>", lambda e: save() if e.widget is win else None, add="+")
        return save

    def ptr_history(self):
        path = self._ptr_file()
        scans = read_scan_file(path)
        if not scans:
            messagebox.showinfo("指针扫描", "还没有保存过搜索结果。\n搜索一次就会自动存一份。")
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
        tree = ttk.Treeview(wrap, columns=("time", "target", "depth", "num", "range", "used",
                                          "last", "count"),
                            show="headings", style="Grid.Treeview", selectmode="extended")
        for c, txt, w in (("time", "时间", 145), ("target", "目标地址", 105),
                          ("depth", "层数", 50), ("num", "候选", 50),
                          ("range", "范围", 70), ("used", "实搜", 70),
                          ("last", "末跳", 65), ("count", "指针数", 55)):
            tree.heading(c, text=txt)
            tree.column(c, width=w, anchor="center")
        attach_scroll(wrap, tree)
        order = list(reversed(scans))
        for i, s in enumerate(order):
            tree.insert("", "end", iid=str(i),
                        values=(s["stamp"], "%X" % s["target"], s["depth"], s["num"],
                                "%X" % s["range"],
                                ("%X" % s["used"]) if s.get("used") and s["used"] != s["range"] else "",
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
                                    (self.p_range, s["range"], True)):
                wdg.delete(0, "end")
                wdg.insert(0, "%X" % v if hexmode else str(v))
            self.ptr_render()
            if len(picks) > 1:
                self.ptr_level_lbl.config(text="载入：%d 条历史 → %d 个指针%s"
                                               % (len(picks), len(chains),
                                                  "（去重 %d）" % (total - len(chains))
                                                  if total > len(chains) else ""))
                self.status.config(text="已载入 %d 条历史：合并 %d 条 → %d 个指针%s"
                                        % (len(picks), total, len(chains),
                                           "（去掉 %d 条重复）" % (total - len(chains))
                                           if total > len(chains) else ""))
            else:
                self.ptr_level_lbl.config(text="载入：%s" % s["stamp"])
                self.status.config(text="已载入 %s 的 %d 个指针" % (s["stamp"], len(chains)))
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
                                          "\n".join("%s   目标 %X   指针 %d 个"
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
            messagebox.showinfo("指针扫描", "还没有结果可导出")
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
            self.status.config(text="正在抓取指针，稍等一下再搜…")
            return
        if not self.ptr_ix:
            if not self.n:
                messagebox.showinfo("指针扫描", "还没有索引。\n连上 Switch 点「搜索」会自动抓。")
                return
            self.ptr_dump(then=self.ptr_search)     # 自动抓，抓完直接接着搜
            return
        p = self._ptr_params_ok()
        if p is None:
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

        # 只按你填的范围搜一次（0 条就是 0 条，不再自动放大重试）
        asked = p["range"]
        rng = max(0x800, asked)           # 填得比 0x800 小就抬到 0x800
        budget = max(5, p["budget"])

        def job():
            t0 = time.time()
            last = ptr_last_for(rng)
            self.q.put(("status", "范围 0x%X：搜索中…（最多 %.0f 秒）" % (rng, budget)))
            ch = ix.chains(p["target"], p["depth"], rng, PTR_MAXNODE,
                           budget, p["chains"] or PTR_CHAIN_MAX,
                           stop=lambda: self.ptr_stop,
                           num=self._ptr_num_arg(p))
            return ch, time.time() - t0, last

        def done(r):
            ch, sec, last = r
            self.ptr_chains = ch
            self.ptr_render()
            if ch:
                self.ptr_save_scan(ch, p, rng, last, ix.main[0] if ix.main[0] else self.ptr_main)
                # 输入框保持用户填的值不删——只把实际用的范围写进常驻标签和状态栏
                if rng == asked:
                    detail = "范围 0x%X、末段 0x%X" % (rng, last)
                else:
                    detail = ("范围 0x%X、末段 0x%X（你填的 0x%X 太小，按最低 0x800 搜）"
                              % (rng, last, asked))
                self.ptr_level_lbl.config(text="整段搜索：%d 个指针（%s）" % (len(ch), detail))
                self.status.config(text="搜索完成：%d 个指针，%.1f 秒（%s）"
                                        % (len(ch), sec, detail))
                if self.n:
                    self.ptr_verify()
            else:
                self.ptr_level_lbl.config(text="整段搜索：0 个指针")
                self.status.config(text="0 个指针（只搜了范围 0x%X）。"
                                        "可以加大范围 / 候选数重试，或用「开始+逐层」看候选"
                                        % rng)

        self.run(job, done, "搜索指针…",
                 on_error=lambda m: messagebox.showerror("指针搜索", m))

    # ---- 逐层（Breeze 的 Start / next depth / Analyse / Delete offset）
    def _ptr_need_index(self, then):
        """没索引时：能连就自动抓，抓完接着干。"""
        if self.ptr_ix:
            return True
        if not self.n:
            messagebox.showinfo("指针扫描", "还没有索引。\n连上 Switch 点「搜索」会自动抓。")
            return False
        if self.ptr_busy:
            self.status.config(text="正在抓取指针，稍等一下…")
            return False
        self.ptr_dump(then=then)
        return False

    def ptr_start(self):
        if not self._ptr_need_index(self.ptr_start):
            return
        p = self._ptr_params_ok()
        if p is None:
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
        p = self._ptr_params_ok()
        if p is None:
            return
        ix = self.ptr_ix
        frontier = list(self.ptr_frontier)
        blocked = self.ptr_blocked
        level = self.ptr_level

        def job():
            t0 = time.time()
            nxt, found = ix.expand(frontier, p["range"], PTR_MAXNODE,
                                   self._ptr_num_arg(p), blocked)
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
            self.ptr_level_lbl.config(text="第 %d 层：%d 个节点，新增 %d 个指针（共 %d）"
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
        p = self._ptr_params_ok()
        if p is None:
            return
        ix = self.ptr_ix
        frontier = list(self.ptr_frontier)[:200]

        def job():
            rows = []
            for q, offs, hist in frontier:
                rows.extend(ix.candidates(q, p["range"],
                                          self._ptr_num_arg(p), cap=400))
                if len(rows) >= 4000:
                    break
            return rows

        self.run(job, lambda rows: self._ptr_analyse_win(rows), "列出候选…",
                 on_error=lambda m: messagebox.showerror("分析", m))

    def _ptr_analyse_win(self, rows):
        win = tk.Toplevel(self.root)
        win.title("候选 — 第 %d 层（%d 个节点）" % (self.ptr_level, len(self.ptr_frontier)))
        self._dialog(win, "win_analyse", "820x480")
        win.lift()
        win.focus_force()
        bar = ttk.Frame(win, padding=6)
        bar.pack(fill="x")
        ttk.Label(bar, text="这里删的是「下一层」还没用上的候选指针；不会删掉下面结果表里已经出来的指针。"
                           "（结果里的指针请在结果表右键「删除该行」）").pack(side="left")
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
        attach_scroll(wrap, tree)
        keys = {}
        for i, (q, off, s, is_main, kept) in enumerate(rows):
            iid = str(i)
            keys[iid] = (q, off, s)
            tree.insert("", "end", iid=iid, tags=("odd",) if i % 2 else (),
                        values=(addr_plain(q), "%X" % off, addr_plain(s),
                                "main" if is_main else "heap",
                                "命中" if (is_main and kept) else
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

    def _ftype_sync(self):
        """浮点类型不需要十六/十进制之分：把 HEX 勾选框置灰。"""
        try:
            self.f_hex_chk.config(
                state="disabled" if self.f_type.get() in FLOAT_TYPES else "normal")
        except (tk.TclError, AttributeError):
            pass

    def _ptr_filter_expected(self, size):
        txt = self.f_value.get().strip()
        if not txt:
            return None
        isf = self.f_type.get() in FLOAT_TYPES
        try:
            if isf:
                return pack_val(float(txt), size, True)
            t = txt.replace(" ", "")
            if t.lower().startswith("0x"):        # 写了 0x 就按十六进制，不看勾选
                v = int(t, 16)
            elif self.f_hex.get():
                v = int(t, 16)
            else:
                v = int(t, 10)
            return pack_val(v, size, False)
        except ValueError:
            raise ValueError("过滤值格式不对：%s" % txt)

    def ptr_filter(self):
        if not (self.n and self.ptr_chains):
            messagebox.showinfo("指针扫描", "先搜索出结果再过滤")
            return
        use_val = self.f_chk_value.get()
        use_pre = self.f_chk_prefix.get()
        if not (use_val or use_pre):
            messagebox.showinfo("指针扫描", "先勾上「数值」或「基址」其中一项")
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
            messagebox.showinfo("指针扫描", "没有 main 基址，先连接或搜索一次")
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
        attach_scroll(wrap, tree)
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
        # 一定要用「当前」main：游戏重启后基址会变，旧基址走链必然全断
        main0 = (getattr(self.n, "main_addr", 0)
                 or (self.ptr_ix.main[0] if self.ptr_ix else 0)
                 or self.ptr_main)
        if not main0:
            self.status.config(text="没有 main 基址，先连接或搜索一次")
            return
        self.ptr_main = main0          # 同步，导出/跳转也用新的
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
            self.ptr_count.config(text="共 %d 个指针，%d 个已落地（%s）"
                                       % (len(self.ptr_chains), ok,
                                          time.strftime("%H:%M:%S")))
            if ok == len(out) and out:
                self.status.config(text="✓ 刷新落地完成：%d 个指针全部走通（%.1f 秒）"
                                        % (len(out), sec))
            else:
                self.status.config(text="✓ 刷新落地完成：%d / %d 个指针能走通（%.1f 秒），"
                                        "剩下的可用「删除无效」清掉"
                                        % (ok, len(out), sec))

        self.run(job, done, "刷新落地…",
                 on_error=lambda m: self.status.config(
                     text="× 刷新落地失败：" + m.splitlines()[0]))

    def ptr_drop_invalid(self):
        """把走不通的链（落地地址为空）从结果里删掉。"""
        if not self.ptr_chains:
            messagebox.showinfo("指针扫描", "还没有结果")
            return
        if not self.ptr_land:
            messagebox.showinfo("指针扫描", "还没验证过落地：先点「刷新落地」，或者搜索一次")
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
            messagebox.showinfo("指针扫描", "没有走不通的指针，不用删")
            return
        self.ptr_chains = keep
        self.ptr_land = land
        self.ptr_keep = set()
        self.ptr_render()
        self.status.config(text="已删除 %d 个走不通的指针，剩 %d 个" % (drop, len(keep)))

    def ptr_save_history(self):
        """把当前结果和参数手动存进 ptr/<TID>.txt。"""
        if not self.ptr_chains:
            messagebox.showinfo("指针扫描", "还没有结果可保存")
            return
        p = self._ptr_params_ok()
        if p is None:
            return
        main = (self.ptr_ix.main[0] if self.ptr_ix else 0) or self.ptr_main
        rng = p["range"]
        self.ptr_save_scan(self.ptr_chains, p, rng, ptr_last_for(rng), main)
        self.status.config(text="已保存 %d 个指针 → %s"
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
        self.ptr_count.config(text="共 %d 个指针%s"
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
            self._sync_watch_items()
        self.ptr_menu.tk_popup(ev.x_root, ev.y_root)

    def who_from_ptr(self):
        """指针结果右键：「读写追踪这个地址」——用这条链的落地地址。"""
        i = self._ptr_pick()
        if i is None:
            return
        land = (self.ptr_land or {}).get(i)
        if land and land[0]:
            self.who_watched(land[0])
        else:
            self.status.config(text="这个指针还没算出落地地址，先点「刷新落地」")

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
            self.status.config(text="这个指针还没验证过，先在「高级 → 刷新落地」里刷一下")
            return
        self.nb.select(self.t_mem)
        self.goto_addr(land[0])

    def ptr_copy_chain(self):
        i = self._ptr_pick()
        if i is None:
            return
        base, offs = self.ptr_chains[i]
        self.copy_text(chain_text(base, offs))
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
                                           it.get("note") or "-",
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
                           "defval": None, "defval_text": "", "fixed": False,
                           "note": ""})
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
                           "fixed": False, "note": ""})
        self.watch_render()
        self.watch_refresh()
        self.status.config(text="已添加到监视列表：" + expr)
        return True

    def watch_clear(self):
        self.watch = []
        self._watch_lock_sync()
        self.watch_render()

    def _watch_sel(self):
        sel = self.watch_tree.selection()
        if not sel:
            return None
        try:
            return self.watch[int(sel[0])]
        except (ValueError, IndexError):
            return None

    def _watch_col_key(self, x):
        """点击的横坐标 → 列名。identify_column 给的是 #N，插入新列会全错位。"""
        cid = self.watch_tree.identify_column(x)
        try:
            n = int(cid[1:]) - 1
        except (ValueError, TypeError):
            return ""
        cols = self.watch_tree["columns"]
        return cols[n] if 0 <= n < len(cols) else ""

    # ---- 单击：锁定 / 刷新 / 类型
    def watch_click(self, ev):
        iid = self.watch_tree.identify_row(ev.y)
        key = self._watch_col_key(ev.x)
        if not iid:
            return
        try:
            it = self.watch[int(iid)]
        except (ValueError, IndexError):
            return
        if key == "":                        # 树列：锁定开关
            it["lock"] = not it.get("lock")
            if it["lock"]:
                if it.get("raw"):
                    it["defval"] = it["raw"]
                self._watch_lock_now(it)      # 勾上就立刻写一次，不用等「自动刷新」
            else:
                self.watch_render()
                self._watch_lock_sync()       # 一条都不锁了就停常驻循环
                self.status.config(text="%s：解除锁定" % it["expr"])
        elif key == "refresh":
            it["refresh"] = not it.get("refresh", True)
            self.watch_render()
            if it.get("refresh", True):
                self.watch_refresh()
        elif key == "type":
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
        key = self._watch_col_key(ev.x)
        if not iid:
            return
        try:
            it = self.watch[int(iid)]
        except (ValueError, IndexError):
            return
        if key == "note":
            self._watch_edit_note(it, iid)
        elif key in ("expr", "addr"):
            self._watch_edit_expr(it, iid, key, key == "addr")
        elif key == "val":
            self._watch_edit_num(it, iid, "val", False)
        elif key == "hex":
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

    def _watch_edit_expr(self, it, iid, key, is_addr):
        # 两列互不影响：addr 改「当下地址」（固定住，不再看表达式）；
        # expr 改表达式（恢复按链解析）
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

        self._watch_inline(iid, key, var, commit)

    def _watch_edit_note(self, it, iid):
        var = tk.StringVar(value=it.get("note", ""))

        def commit():
            note = var.get().replace("\t", " ").strip()
            if note == it.get("note", ""):
                return
            it["note"] = note
            self.watch_render()
            self.status.config(text="备注已保存：" + (note or "（空）"))

        self._watch_inline(iid, "note", var, commit)

    def watch_edit_note(self):
        """右键「编辑备注」：在选中行上就地编辑。"""
        it = self._watch_sel()
        if not it:
            self.status.config(text="先在监视列表里点一行")
            return
        iid = next((str(i) for i, x in enumerate(self.watch) if x is it), "")
        if not iid:
            return
        self.watch_tree.see(iid)
        self.root.update_idletasks()
        self._watch_edit_note(it, iid)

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
        self._dialog(dlg, "win_setval")          # 居中 + 记住位置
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
                try:
                    a = self._watch_addr(it)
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
                if it.get("lock") and not it.get("defval") and d:
                    it["defval"] = d      # 锁定但还没值：把刚读到的当前值当锁定值
            self.watch_render()
            self._watch_lock_sync()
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

    # ---- 锁定：勾上就写，之后常驻重写（不依赖「自动刷新」）
    def _watch_addr(self, it):
        """表达式 / 固定地址 → 当前绝对地址；失败抛异常。"""
        if it.get("fixed") and it.get("addr"):
            return it["addr"]          # 地址列被手动改过：直接用这个地址，不看表达式
        expr = it["expr"].strip()
        if all(c in "0123456789abcdefABCDEFxX" for c in expr):
            return int(expr, 16)
        return self.eval_pointer(expr)

    def _watch_lock_stop(self):
        job = self._watch_lock_job
        self._watch_lock_job = None
        if job:
            try:
                self.root.after_cancel(job)
            except (tk.TclError, ValueError):
                pass

    def _watch_lock_sync(self):
        """有锁定行就让常驻循环跑着，一条都没锁就停。"""
        if self.n and any(it.get("lock") for it in self.watch):
            if not self._watch_lock_job:
                self._watch_lock_job = self.root.after(WATCH_HOLD_MS,
                                                       self._watch_lock_tick)
        else:
            self._watch_lock_stop()

    def _watch_hold_value(self, it):
        """锁定行要写回去的值：defval > 导入的 defval_text > 当前读到的原值。"""
        data = it.get("defval")
        if data:
            return data
        txt = it.get("defval_text")
        if txt:
            try:
                v, sz, isf = self._watch_parse(it, txt)
                return pack_val(v, sz, isf)
            except ValueError:
                pass
        return it.get("raw")

    def _watch_lock_now(self, it):
        """刚勾上锁定：解析地址并立刻写一次（之后交给常驻循环）。"""
        if not self.n:
            it["lock"] = False
            self.watch_render()
            self.status.config(text="先连接 Switch，锁定才有地方写")
            return
        size = TYPES.get(it["type"], 4)

        def job():
            a = self._watch_addr(it)
            data = self._watch_hold_value(it)
            if not data:
                d = self.n.read(a, size, strict=True)[0]
                if not d or len(d) != size:
                    raise NxError("读不到当前值")
                data = d
            self.n.write(a, data)
            return a, data

        def done(r):
            a, data = r
            it["addr"], it["raw"], it["defval"] = a, data, data
            self.watch_render()
            self.status.config(text="已锁定 %s（每 %.1f 秒保持一次，再点取消）"
                                    % (it["expr"], WATCH_HOLD_MS / 1000.0))
            self._watch_lock_sync()

        def fail(msg):
            it["lock"] = False
            self.watch_render()
            self.status.config(text="× 锁定失败：" + str(msg).splitlines()[0])

        try:
            self.watch_tree.selection_set(str(self.watch.index(it)))
        except (ValueError, tk.TclError):
            pass
        self.run(job, done, "锁定 %s…" % it["expr"], on_error=fail)

    def _watch_lock_tick(self):
        """只重写锁定行（不读其它行），所以不需要开「自动刷新」。"""
        self._watch_lock_job = None
        if not self.n:
            return
        acts = [it for it in self.watch if it.get("lock")]
        if not acts:
            return                        # 没有锁定行了：循环自然结束
        if self._watch_lock_busy:         # 上一拍还没写完就跳一拍，不堆线程
            self._watch_lock_job = self.root.after(WATCH_HOLD_MS,
                                                  self._watch_lock_tick)
            return
        self._watch_lock_busy = True
        n = self.n

        def job():
            try:
                for it in acts:
                    if not it.get("lock"):
                        continue
                    data = self._watch_hold_value(it)
                    try:
                        a = self._watch_addr(it)
                        if not data:
                            size = TYPES.get(it["type"], 4)
                            data = n.read(a, size, strict=True)[0]
                            if not data or len(data) != size:
                                continue
                        n.write(a, data)
                    except (NxError, OSError, ValueError):
                        continue
                    it["addr"], it["raw"], it["defval"] = a, data, data
            finally:
                self._watch_lock_busy = False

        threading.Thread(target=job, daemon=True).start()
        self._watch_lock_job = self.root.after(WATCH_HOLD_MS, self._watch_lock_tick)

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
                    note = parts[4].strip() if len(parts) > 4 else ""
                    self.watch.append({"expr": expr, "type": typ, "addr": None,
                                       "raw": None, "err": "",
                                       "lock": mode in ("lock", "锁定"),
                                       "refresh": mode not in ("hold", "暂停"),
                                       "defval": None, "defval_text": dflt,
                                       "note": note})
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
                fp.write("# expr<TAB>type<TAB>mode<TAB>default<TAB>note\n")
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
                    note = (it.get("note") or "").replace("\t", " ").replace("\n", " ")
                    fp.write("%s\t%s\t%s\t%s\t%s\n"
                             % (it["expr"], TYPE_CODES.get(it["type"], "u32"), mode,
                                dflt, note.strip()))
        except OSError as e:
            messagebox.showerror("导出", str(e))
            return
        self.status.config(text="已导出 %d 条" % len(self.watch))

    def watch_popup(self, ev):
        iid = self.watch_tree.identify_row(ev.y)
        if not iid:
            return
        self.watch_tree.selection_set(iid)
        self._sync_watch_items()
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
        self.copy_text(s)
        self.status.config(text="已复制 " + s)

    def watch_del(self):
        it = self._watch_sel()
        if not it:
            return
        self.watch.remove(it)
        self._watch_lock_sync()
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
        ttk.Button(r4, text="写入", width=5, command=self.poke).pack(side="left")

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
        attach_scroll(sw, self.selinfo)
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
        vsb = thin_sb(hwrap, "vertical", self.hexbox.yview)
        self.hexbox.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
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
        self.hexbox.tag_configure("bad", foreground="#5b6470")      # 这一页没映射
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
        self.mem_menu.add_command(label="计算 heap+ 表达式", command=self.heap_from_mem)
        self.mem_menu.add_separator()
        self.mem_menu.add_command(label="指针扫描这个地址", command=self.ptr_from_mem)
        self.mem_menu.add_command(label="添加到监视列表", command=self.mem_to_watch)
        self.mem_menu.add_command(label="读写追踪这个地址",
                                  command=self.who_from_mem, state="disabled")
        self.mem_menu.add_command(label="制作金手指…", command=self.mem_to_cheat)
        self.mem_menu.add_command(label="做 ASM 钩子（这里的指令）…",
                                  command=self.hook_from_mem)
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
        """Ctrl+C 一律写系统剪贴板：Tk 自己的剪贴板在进程退出后就没了。

        返回值 "break" 是为了拦住 Tk 默认复制——它会把真数据换成「延迟渲染」，
        一关客户端剪贴板就变空。
        """
        w = getattr(ev, "widget", None) if ev is not None else None
        if w is None:
            w = self.root.focus_get()
        if w is None:
            return None
        if w is getattr(self, "hexbox", None):
            return self.copy_hex(ev)          # 内存页：按字节复制
        if isinstance(w, tk.Text):
            try:
                txt = w.get("sel.first", "sel.last")
            except tk.TclError:
                return None
            if txt:
                self.copy_text(txt)
                self.status.config(text="已复制 %d 个字符" % len(txt))
                return "break"
            return None
        if isinstance(w, (tk.Entry, ttk.Entry, ttk.Combobox)):
            try:
                if not w.selection_present():
                    return None
                txt = w.selection_get()
            except (tk.TclError, AttributeError):
                return None
            if txt:
                self.copy_text(txt)
                self.status.config(text="已复制 %d 个字符" % len(txt))
                return "break"
            return None
        if not self._sel_chars():
            return None
        return self.copy_hex(ev)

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
            self._show_sel()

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
        self.copy_text(txt)
        self.status.config(text="已复制 %d 字节（%s）"
                              % (len(raw) // 2, "ASCII" if fmt == "ascii" else "HEX"))
        return "break"        # 拦住 Tk 默认的「延迟渲染」复制，否则一关客户端剪贴板就空

    def copy_sel_addr(self):
        if self.sel is None:
            self.status.config(text="先点一个字节")
            return
        s = addr_plain(self.sel)
        self.copy_text(s)
        self.status.config(text="已复制地址 %s" % s)

    def popup_mem(self, ev):
        try:                      # 右键也把鼠标下的字节选中，这样“指针扫描/加监视”用的是它
            line, col = self._idx(ev)
            k = self._byte_of(col)
            off_k = 15 - k if self._big_endian() else k
            self.sel = self._buf_start + (line - 1) * 16 + off_k   # 用页首址，不是 cur
            self._anchor = self._cur = (line, k)
            self._apply_sel()
            self._show_sel()
        except (tk.TclError, ValueError):
            pass
        self._sync_watch_items()
        self.mem_menu.tk_popup(ev.x_root, ev.y_root)

    # ---- 线程
    def run(self, fn, done=None, busy="处理中…", on_error=None):
        if busy:
            self.status.config(text=busy)
        gen = self._job_gen

        def work():
            self._tls.gen = gen
            def stale():
                return gen != self._job_gen
            try:
                r = fn()
            except (NxError, ValueError) as e:
                if stale():
                    return
                self.q.put(("err", on_error, str(e)) if on_error else ("status", "× %s" % e))
                return
            except OSError as e:
                if stale():
                    return
                self.q.put(("err", on_error, "连接错误：%s" % e) if on_error
                           else ("status", "× 连接错误：%s" % e))
                return
            except Exception as e:                # noqa: BLE001
                import traceback
                traceback.print_exc()
                if stale():
                    return
                msg = "%s: %s" % (type(e).__name__, e)
                self.q.put(("err", on_error, msg) if on_error
                           else ("status", "× " + msg))
                return
            if stale():                            # 被重置了：结果直接丢掉
                return
            if done:
                self.q.put(("done", done, r))
            else:
                self.q.put(("status", "完成"))

        threading.Thread(target=work, daemon=True).start()

    def pump(self):
        for _ in range(200):            # 一次最多 200 条，剩下的下一拍再处理
            try:
                item = self.q.get_nowait()
            except queue.Empty:
                break
            if item[0] == "prog":       # 进度只取最新：中间那些丢掉
                while True:
                    try:
                        nxt = self.q.get_nowait()
                    except queue.Empty:
                        break
                    if nxt[0] == "prog":
                        item = nxt
                    else:
                        self.q.queue.appendleft(nxt)
                        break
            try:
                if item[0] == "page":
                    self.refreshing = False
                    if item[1] == self._buf_start and item[2]:
                        self.render_page(item[1], item[2])
                elif item[0] == "status":
                    self.status.config(text=item[1])
                elif item[0] == "prog":
                    if len(item) > 3 and item[3] >= 0 and item[3] != self._job_gen:
                        continue                     # 重置后旧任务的进度不再刷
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
        """进度回调（可能来自多个线程）：限到 10 次/秒，否则主线程光刷界面就卡死。

        文本里带已用秒数和预计剩余，长任务看着有数。
        """
        now = time.time()
        with self._prog_lock:
            if now - self._prog_t < 0.1:
                return
            self._prog_t = now
        sec = now - (self._prog_start or now)
        pct = 100.0 * done / max(1, total)
        txt = "%.1f / %.1f MB   %.0f%%" % (done / (1 << 20), total / (1 << 20), pct)
        if extra:
            txt += "   命中 %d" % extra
        txt += "   已用 %.0f 秒" % sec
        self.q.put(("prog", pct, txt, getattr(self._tls, "gen", -1)))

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
        self._lock_conn(True)
        self.run(lambda: self.n.prepare(resume=True), self._attached,
                 "附加并枚举映射…", on_error=self._attach_fail)

    def connect_emu(self):
        """连模拟器：直读（默认）；读不到内存镜像才退回 GDB Stub（慢 100 倍）。"""
        if self.n:
            return
        errs = []
        for make in (lambda: FastNx("127.0.0.1", GdbNx.GDB_PORT),
                     lambda: GdbNx("127.0.0.1", GdbNx.GDB_PORT)):
            try:
                self.n = make()
                break
            except NxError as e:
                errs.append(str(e))
        if not self.n:
            seen, uniq = set(), []          # 直读和 GDB 两条路往往报同一句话，只显一次
            for msg in errs:
                if msg not in seen:
                    seen.add(msg)
                    uniq.append(msg)
            messagebox.showerror("模拟器", "\n\n".join(uniq))
            return
        kind = getattr(self.n, "kind_name", "模拟器")
        try:                         # 上次异常退出可能把观察点 / 断点留在模拟器里
            self.n.stale_watch = self.conf.get("watch_last")
            self.n.stale_breaks = self.conf.get("breaks")
        except AttributeError:
            pass
        self.info.config(text="%s已连接，等待游戏加载…" % (kind and "[%s] " % kind))
        self._lock_conn(True)
        self.run(lambda: self.n.prepare(resume=True,
                                        note=lambda s: self.q.put(("status", s))),
                 self._attached, "等待游戏加载（最长 180 秒）…",
                 on_error=self._attach_fail)

    def _ptr_num_arg(self, p):
        """这次搜索要不要按 Offset Num 截断每节点候选；None = 不限（Breeze 语义）。"""
        if p.get("emu") and not EMU_OFFSETNUM:
            return None
        return p["num"]

    def _ptr_num_toggle(self, emu):
        """Offset Num 输入框：实机一直显示；模拟器看 EMU_OFFSETNUM。"""
        box = getattr(self, "num_box", None)
        if box is None:
            return
        try:
            if emu and not EMU_OFFSETNUM:
                box.pack_forget()
            else:
                before = getattr(self, "_ptr_lbls", {}).get("range")
                if before is not None:
                    box.pack(side="left", before=before)
                else:
                    box.pack(side="left", padx=(8, 0))
        except tk.TclError:
            pass

    def _memmap_btn_state(self):
        """刷新按钮：只有「连着模拟器」时可点。实机映射每次现查，刷它没意义。"""
        try:
            if not self.n:
                st = "disabled"
            elif getattr(self.n, "is_emu", False):
                st = "normal" if not getattr(self, "_scanning", False) else "disabled"
            else:
                st = "disabled"
            self.b_memmap.config(state=st)
        except (AttributeError, tk.TclError):
            pass

    def _lock_conn(self, busy):
        """连上后锁住 IP / 连接 / 模拟器；断开后恢复。"""
        state = "disabled" if busy else "normal"
        for w in (self.ip, self.b_conn, self.b_emu):
            try:
                w.config(state=state)
            except tk.TclError:
                pass
        try:
            self.b_disc.config(state="normal" if busy else "disabled")
        except tk.TclError:
            pass

    def _emu_scope(self, emu):
        """模拟器上范围固定「全部可读写」；同时控制「候选(Offset Num)」的显隐。

        Offset Num 是 PointerSearcher-SE 的参数（实机用）；Breeze 的 ptrscan
        没有它，模拟器上改用「每层节点上限」，所以隐藏。
        """
        self._emu = bool(emu)
        self._apply_conds()
        self._cond_scopes(self.cond.get())
        self._ptr_num_toggle(emu)
        if emu:
            # 模拟器也允许挑范围（Breeze 默认扫「全部可写区」，对应这里的全部可读写）
            if self.scope.get() not in SCOPES:
                self.scope.set(SC_ALL)
            self.on_scope()
        self._lock_scope(self._locked)

    def _attached(self, r):
        pid, regs = r
        self.regions = regs
        self.bid = ""
        emu = getattr(self.n, "is_emu", False)      # 后端自己声明，UI 不认具体类
        kind = getattr(self.n, "kind_name", "")
        self.info.config(text="%sTID: %016X    main: 0x%X    heap: 0x%X"
                              % ("[%s] " % kind if emu and kind else ("[模拟器] " if emu else ""),
                                 getattr(self.n, "tid", 0),
                                 self.n.main_addr, self.n.heap_addr))
        self.refresh_scopes()
        self.scope.set(SC_ALL)
        self.on_scope()
        self._emu_scope(emu)
        if self.ptr_ix and self.n.main_addr and self.ptr_ix.main[0] != self.n.main_addr:
            self.ptr_ix = None       # 游戏重启了，旧索引作废，下次搜索自动重抓
            self.ptr_info_set("索引已过期（游戏重启，地址变了），下次搜索会自动重抓")
            self.ptr_level_lbl.config(text="")
        self.status.config(text="已连接", foreground=TAB_PINK)
        self._mem_reset()      # 不自动读 main，等用户自己跳转
        if self.watch:
            self.watch_refresh()   # 连接前就加过的监视项，连上后自动补读
        bid = getattr(self.n, "bid", "")      # 后端能直接给就不用扫；没有就等用到时（金手指页/导出）再读
        if bid:
            self._bid_done(bid)
        self._refresh_tab_state()      # Watch 页签：模拟器才能点
        self._memmap_btn_state()       # 刷新按钮：只有模拟器可点
        if emu:
            self.root.after(2500, self._memmap_auto_refresh)   # 游戏还在加载，稍后再刷几次

    def _attach_fail(self, msg):
        self.status.config(text="× " + msg.splitlines()[0])
        self.n = None
        self._lock_conn(False)
        self._emu_scope(False)
        self.info.config(text="未连接")
        self._refresh_tab_state()
        messagebox.showerror("附加失败", msg + "\n\n" +
                             "\n".join(getattr(self.n, "diag", []) if self.n else []))

    def disconnect(self):
        if self.n:
            for a in list(getattr(self, "c_breaks", ())):
                try:
                    self.n.dbg_break(a, False)      # 先拆断点，不然 stub 会把 brk 留在代码里
                except (OSError, NxError):
                    pass
            try:
                if getattr(self.n, "watch_supported", lambda: False)():
                    self.n.watch_stop()
            except (OSError, NxError):
                pass
            try:
                self.n.close()
            except OSError:
                pass
        self.n = None
        self.bid = ""
        self._cheat_hold_stop()
        self._watch_lock_stop()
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
        self._lock_conn(False)
        self._memmap_btn_state()
        self._emu_scope(False)
        self.info.config(text="未连接")
        self._refresh_tab_state()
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
                self.status.config(text="正在断开：拆观察点 / 断点…")
                self.root.update_idletasks()
            except tk.TclError:
                pass
            try:
                self._cheat_hold_stop()      # 关窗前先停定时写内存
                self._watch_lock_stop()
            except (AttributeError, tk.TclError):
                pass
            try:
                if self.n:
                    for a in list(getattr(self, "c_breaks", ())):
                        try:
                            self.n.dbg_break(a, False)      # 关窗前先把断点拆干净
                        except (OSError, NxError):
                            pass
                    if getattr(self.n, "watch_supported", lambda: False)():
                        try:
                            self.n.watch_stop()      # 先停观察点，不然游戏会停在断点上
                        except (OSError, NxError):
                            pass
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
        self._fix_scope_values()      # 只校准下拉项，不改当前范围（刷新映射时会走这里）
        self.on_scope()

    def _memmap_resume(self):
        """枚举映射 / monitor 命令会让模拟器把 CPU 挂住：做完（或出错）都必须放行。"""
        if not getattr(self.n, "is_emu", False):
            return
        try:
            self.n._ensure_running()
        except (AttributeError, NxError, OSError):
            pass

    def memmap_refresh(self, quiet=False):
        """重新枚举映射表（游戏加载中映射会陆续多出，手动刷一下或连接后自动刷几次）"""
        if not self.n:
            if not quiet:
                self.status.config(text="先连接")
            return
        if getattr(self, "_scanning", False) or getattr(self, "ptr_busy", False):
            return
        if getattr(self, "_memmap_busy", False):
            return              # 上一轮还在枚举：别再发包，两包叠用同一个 stub 会把模拟器顶住
        if not getattr(self.n, "is_emu", False):
            if not quiet:
                self.status.config(text="实机不用刷新：每次搜索都按当前映射现查")
            return
        old = len(self.regions or [])
        self._memmap_busy = True

        def job():
            try:
                return self.n.all_regions(refresh=True)      # 模拟器：强制重枚举
            except TypeError:                                # 实机：本来就每次都现查
                return self.n.all_regions()

        def done(regs):
            try:
                self.regions = regs
                self.refresh_scopes()
                self._memmap_btn_state()
                n_now = len(regs)
                if not quiet or n_now != old:
                    self.status.config(text="映射已刷新：%d 段%s"
                                            % (n_now, "" if n_now == old else
                                               "（之前 %d 段）" % old))
            finally:
                self._memmap_busy = False
                self._memmap_resume()        # 刷完（或中途出错）都放行一次

        def fail(msg):
            self._memmap_busy = False
            self._memmap_resume()            # 枚举抛异常也要放行，不然游戏一直停着

        self.run(job, done, None if quiet else "刷新映射…", on_error=fail)

    def _memmap_auto_refresh(self, left=6, stable=0):
        """刚连上时游戏还在加载（着色器、模块），隔几秒自动再刷几次；两次不变就停。"""
        if not self.n:
            return
        before = len(self.regions or [])
        self.memmap_refresh(quiet=True)

        def tick():
            if not self.n or left <= 1:
                self._memmap_resume()        # 自动刷新的串收手，再放行一次
                return
            after = len(self.regions or [])
            s = stable + 1 if after == before else 0
            if s < 2:                     # 还在长就继续刷，稳定两轮就收手
                self.root.after(3000, lambda: self._memmap_auto_refresh(left - 1, s))
            else:
                self._memmap_resume()

        self.root.after(600, tick)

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
        """手改了起/止就把它记成新的 Range，之后切走再切回不会丢。"""
        try:
            lo = int(self.lo.get().strip(), 16)
            hi = int(self.hi.get().strip(), 16)
        except (ValueError, tk.TclError):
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
        """把起/止填进「自定义范围」；返回是不是真的改了（没改就说明原因）。"""
        if self._locked:
            self.status.config(text="首次搜索后范围已锁定，点「重置」才能改")
            return False
        if not lo or not hi or hi <= lo:
            self.status.config(text="起止无效：止址要比起址大")
            return False
        self.scope.set(SC_RANGE)
        self._picked = (lo, hi)
        self.lo.delete(0, "end")
        self.lo.insert(0, "0x%X" % lo)
        self.hi.delete(0, "end")
        self.hi.insert(0, "0x%X" % hi)
        self.show_range()
        return True

    def region_to_mem(self):
        r = self._ctx_region
        if not r:
            return
        self.nb.select(self.t_mem)
        self.goto_addr(r.addr, keep_text=False)

    def _check_region(self, r):
        """右键映射条的公共判断：有没有选中、这一段能不能当搜索范围。"""
        if not r:
            self.status.config(text="先右键点中一行映射")
            return False
        if not getattr(r, "readable", False):
            self.status.config(text="这一段不可读，不能当搜索范围")
            return False
        if not getattr(r, "size", 0):
            self.status.config(text="这一段长度是 0，不能当搜索范围")
            return False
        return True

    def region_set_range(self):
        r = self._ctx_region
        if not self._check_region(r):
            return
        if self._apply_range(r.addr, r.end):
            self.status.config(text="搜索范围 = 0x%X - 0x%X（%s）"
                                  % (r.addr, r.end, mb(r.size)))

    def region_set_lo(self):
        r = self._ctx_region
        if not self._check_region(r):
            return
        try:
            hi = int(self.hi.get().strip(), 16)
        except (ValueError, tk.TclError):
            hi = 0
        if hi <= r.addr:          # 当前终点在这一段起点左边（或没填）：改成这一整段
            hi = r.end
        if self._apply_range(r.addr, hi):
            self.status.config(text="起点 = 0x%X（%s）" % (r.addr, type_name(r.type)))

    def region_set_hi(self):
        r = self._ctx_region
        if not self._check_region(r):
            return
        try:
            lo = int(self.lo.get().strip(), 16)
        except (ValueError, tk.TclError):
            lo = 0
        if r.end <= lo:           # 当前起点在这一段终点右边（或没填）：改成这一整段
            lo = r.addr
        if self._apply_range(lo, r.end):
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
        if self._emu:          # 模拟器上单击只当是看看，不改范围（要改用右键菜单）
            return
        self._apply_range(r.addr, r.end)

    def popup_hit(self, ev):
        iid = self.tree.identify_row(ev.y)
        if not iid:
            return
        self.tree.selection_set(iid)
        self._sync_watch_items()
        self.hit_menu.tk_popup(ev.x_root, ev.y_root)

    def copy_hit_addr(self):
        sel = self.tree.selection()
        if not sel:
            return
        a = self.tree.item(sel[0], "values")[0]
        self.copy_text(a)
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
        need_val = cond not in CHANGE_CONDS and cond != C_UNKNOWN
        st = "normal" if need_val else "disabled"
        try:
            self.value.config(state=st)
            self.value2.config(state="normal" if cond == C_BTW else "disabled")
            if not self._locked:
                self.vtype.config(state="disabled" if self._scanning else "readonly")
        except tk.TclError:
            pass
        self._sync_hex_enabled()
        self._cond_scopes(cond)

    def _apply_conds(self):
        """按当前状态重建条件下拉：

        - 模拟器首次搜索只给「未知初始值 / 等于」（其余值条件逐槽比较，作首搜太慢）；
        - 实机没有「未知初始值」，首次搜索保留全部值条件（已整块比较，读速）；
        - 「未改变/已改变/增加/减少」要有上一轮结果才有意义。
        """
        emu = bool(getattr(self, "_emu", False))
        has = bool(self.hits)
        vals = []
        for c in CONDS:
            if c == C_UNKNOWN:
                # 未知初始值：只给模拟器，而且只有首次搜索能用
                if emu and not has:
                    vals.append(c)
            elif c in CHANGE_CONDS:
                # 未改变/已改变/增加/减少：要有上一轮结果
                if has:
                    vals.append(c)
            elif emu and not has:
                # 模拟器首次搜索：只给「未知初始值 / 等于」
                if c == C_EQ:
                    vals.append(c)
            else:
                vals.append(c)
        try:
            if list(self.cond["values"]) != vals:
                self.cond["values"] = vals
            if self.cond.get() not in vals:
                self.cond.set(C_EQ)
                try:                       # 复位成「等于」后值框要能输
                    self.value.config(state="normal")
                    self.value2.config(state="disabled")
                except (AttributeError, tk.TclError):
                    pass
        except (AttributeError, tk.TclError):
            pass
        return emu

    def _fix_scope_values(self, cond=None, emu=None):
        """只校准「范围」下拉里有哪些项，不改当前选择、不碰后端。

        刷新映射也会走到这里，所以必须很轻（不然会和模拟器枚举撞上）。
        """
        if cond is None:
            cond = self.cond.get()
        if emu is None:
            emu = bool(getattr(self, "_emu", False))
        allowed = [SC_RANGE, SC_MAINHEAP, SC_HEAP]
        want = allowed if (cond == C_UNKNOWN and emu) else SCOPES
        try:
            if list(self.scope["values"]) != list(want):
                self.scope["values"] = list(want)
        except (AttributeError, tk.TclError):
            pass

    def _cond_scopes(self, cond):
        """「未知初始值」只在 范围 / Main 和 Heap / Heap 下用（且只给模拟器）。

        这几块以外的段（全量可读写 / 线程本地）对游戏数值没意义，
        全量登记几亿个槽纯属浪费内存。
        """
        emu = self._apply_conds()
        if cond == C_UNKNOWN and not emu:
            try:
                self.cond.set(C_EQ)
            except (AttributeError, tk.TclError):
                pass
            cond = C_EQ
        allowed = [SC_RANGE, SC_MAINHEAP, SC_HEAP]
        self._fix_scope_values(cond, emu)
        try:
            if cond == C_UNKNOWN and self.scope.get() not in allowed:
                self.scope.set(SC_MAINHEAP)        # 首次搜索后也要强制切
                self.on_scope()
                try:
                    self.status.config(
                        text="「未知初始值」只在 范围 / Main 和 Heap / Heap 下用，"
                             "已切到 Main 和 Heap")
                except (AttributeError, tk.TclError):
                    pass
        except (AttributeError, tk.TclError):
            pass

    def scope_windows(self):
        sc = self.scope.get()
        if getattr(self, "_emu", False) and self.n and sc != SC_RANGE:
            hlo = getattr(self.n, "heap_addr", 0) or 0
            hhi = getattr(self.n, "heap_end", 0) or 0
            rw = [(r.addr, r.end) for r in self.regions
                  if r.readable and (r.perm & 3) == 3]
            rd = [(r.addr, r.end) for r in self.regions if r.readable]
            if sc == SC_HEAP and hlo and hhi:
                return merge_ranges([(max(a, hlo), min(b, hhi)) for a, b in rw
                                     if b > hlo and a < hhi])
            if sc == SC_MAINHEAP:
                wins = rw
                if hlo and hhi:
                    wins = [(max(a, hlo), min(b, hhi)) for a, b in rw
                            if b > hlo and a < hhi]
                lo, hi = self.main_range()
                if lo:
                    # main 取「main_range 里真实映射到的可读段」（代码 + 数据都要）：
                    # 不能把 main_range 整条塞进去——它会把 ≤64 KB 的空洞也框进去，
                    # 直读这些页只能读到 0，于是冒出一堆没映射的候选；
                    # 也不能只取可写段——那样 main 的代码/只读数据整个消失。
                    wins.extend((max(a, lo), min(b, hi)) for a, b in rd
                                if b > lo and a < hi)
                return merge_ranges(wins)
            return merge_ranges(rw)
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
        """扫描中：搜索按钮置灰、取消亮起；没有候选/没有历史时对应按钮也点不了。"""
        self._scanning = running
        try:
            self.b_first.config(state="disabled" if (running or self._locked) else "normal")
            self.b_next.config(state="normal" if (self.hits and not running) else "disabled")
            self.b_cancel.config(state="normal" if running else "disabled")
            self.b_undo.config(state="normal" if (self.hist and not running) else "disabled")
        except (AttributeError, tk.TclError):
            pass

    def _lock_scope(self, locked):
        """首次搜索后范围也不能再改，直到重置；模拟器上则一直是灰的。"""
        frozen = bool(locked)      # 模拟器也能选范围，只是首次搜索后会锁
        try:
            self.scope.config(state="disabled" if frozen else "readonly")
            self.lo.config(state="disabled" if frozen else "normal")
            self.hi.config(state="disabled" if frozen else "normal")
        except tk.TclError:
            pass

    def _with_pause(self, fn):
        """实机：读内存期间先暂停游戏，读完自动恢复（读到的是同一时刻的内存）。

        模拟器不暂停：它的「暂停」是 GDB 中断，整段筛选要冻结几十秒，体验很差。
        """
        if getattr(self.n, "is_emu", False):
            return fn()
        try:
            self.n.pause()
        except NxError:
            pass
        try:
            return fn()
        finally:
            try:
                self.n.resume()
            except NxError:
                pass

    def _begin_scan(self, job, done, busy, fail):
        """搜索/筛选入口共用：清进度 → 置运行态 → 起线程。"""
        self.stop = False
        self.prog["value"] = 0
        self._prog_start = time.time()
        self._scan_state(True)
        self.run(job, done, busy, on_error=fail)

    def do_cancel(self):
        """取消当前正在跑的一轮（搜索 / 再次筛选 / 读值），不影响已有结果。"""
        self.stop = True
        self.status.config(text="已发出取消，当前这一轮会停在中途")

    def _cancelled(self):
        """这一轮要不要停：手动取消，或者已被「重置」作废（代次变了）。

        代次判断放在本线程里，重置后再开新搜索也不会把旧线程“复活”。
        """
        g = getattr(self._tls, "gen", None)
        return self.stop or (g is not None and g != self._job_gen)

    def clear(self):
        # 重置 = 中断在跑的那一轮：不叫停的话，后台线程会继续读，
        # 进度条一直走，而且跑完还会把候选又填回来。
        self._job_gen += 1          # 作废所有在跑的活的结果
        self.stop = True             # 让扫描循环尽快退出
        self.hits = []
        self._vals = {}
        self._prev_vals = {}
        self._scan_raw = b""
        self._scan_sec = None
        self.page_no = 0
        self.hist = []
        self._locked = False
        self._lock_type(False)
        self._lock_scope(False)
        self._apply_conds()          # 没候选了 → 变化类条件重新隐藏
        self._scan_state(False)
        try:                         # 进度条回零，状态栏也不再显示“搜索中”
            self.prog["value"] = 0
        except Exception:            # noqa: BLE001
            pass
        self.tree.delete(*self.tree.get_children())
        self.count.config(text="候选 0")
        self.page_lbl.config(text="第 0 / 0 页")
        self.status.config(text="已重置，后台那一轮已中止")

    def do_search(self):
        if not self.n:
            messagebox.showinfo("未连接", "先点连接")
            return
        size = TYPES[self.vtype.get()]
        cond = self.cond.get()
        if cond == C_UNKNOWN and not getattr(self.n, "is_emu", False):
            self.cond.set(C_EQ)              # 实机：下拉里本来就没这一项
            self.status.config(text="实机（Noexes）不支持「未知初始值」，已切回「等于」")
            return
        value = None
        value2 = None
        try:
            if cond != C_UNKNOWN:          # 未知初始值不比较数值，值框不用读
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
            messagebox.showerror("参数", "「介于」需要在右边「至」再填一个值")
            return
        if cond in CHANGE_CONDS:
            messagebox.showerror("条件", "「%s」需要先有一轮结果，请用「再次搜索」" % cond)
            return

        # HEX 勾选单向同步到结果表的 HEX 显示（不改反向）
        self.res_hex.set(bool(self.is_hex.get()))
        fkind = self._is_float()      # 先在主线程把控件值读出来，线程里不碰 Tk
        align = bool(self.align.get())
        self._locked = True
        self._lock_type(True)        # 类型锁死，避免后续再次搜索对不上
        self._lock_scope(True)

        def job():
            self.n.last_search_note = ""
            if cond == C_UNKNOWN:            # 未知初始值：只存快照，不比较
                return self._snap_read(ws, size, fkind,
                                       self._cancelled, self.progress), None, None
            sf = getattr(self.n, "search_first", None)   # PC connect：服务端扫
            if sf is not None:
                # 先估一下命中量：上亿条时走带位图的那条，否则地址数组会吃十几 GB，
                # 而且后面的「再次搜索」只能逐条比，慢很多。
                try:
                    segs = cut_segs(self.n, ws) or ws
                except (NxError, OSError, AttributeError):
                    segs = ws
                step0 = size if align else 1
                try:
                    proj = _project(self.n, segs, size, step0, cond, value, value2,
                                    fkind)
                except (NxError, OSError):
                    proj = 0
                if proj > BIT_DENSE:
                    self.n.last_search_note = "预计约 %s 个命中，已改走位图" % fmt_n(proj)
                    h, r = search(self.n, ws, size, value, cond, value2,
                                  align=align, progress=self.progress,
                                  stop=self._cancelled, fkind=fkind)
                    return h, r, None
                hits, raw = sf(size, value, cond, value2, fkind,
                               stop=self._cancelled, progress=self.progress,
                               align=align, windows=ws)
                return hits, raw, None
            try:
                self.n.pause()
            except NxError:
                pass
            try:
                hits, raw = search(self.n, ws, size, value, cond, value2,
                                   align=align, progress=self.progress,
                                   stop=self._cancelled, fkind=fkind)
                return hits, raw, None
            finally:
                try:
                    self.n.resume()
                except NxError:
                    pass

        def done(r):
            hits, raw, snap = r
            if hits is None:                 # 取消 / 读失败
                self._scan_state(False)
                self.status.config(text="已取消：快照没建起来，再点一次「首次搜索」")
                return
            sec = time.time() - (self._prog_start or time.time())
            self._scan_sec = sec           # 用时常驻在「候选」标签里
            self._undo_set()
            self.page_no = 0
            if isinstance(hits, SnapScan):   # 未知初始值：快照
                self.hits = hits
                self._vals = {}
                self._prev_vals = {}
                self._scan_raw = b""
                self.show_hits(size, None)
            else:
                # hits 是 array('Q')，raw 是按同顺序排的原始值字节（不再建 dict）
                self._prev_vals = {}
                self._vals = {}
                self._scan_raw = raw
                self.hits = hits
                self.show_hits(size, None)
            self._apply_conds()              # 有候选了 → 解锁「未改变/已改变/增加/减少」
            self._scan_state(False)          # 先更新 hits/hist，再刷新按钮状态
            note = getattr(self.n, "last_search_note", "")
            if isinstance(hits, SnapScan):
                self.q.put(("prog", 100.0, "快照完成：%s 个槽 / %s，共 %.1f 秒"
                            % (fmt_n(len(hits)), mb(hits.nbytes), sec)))
                return
            if isinstance(hits, BitHits):
                self.q.put(("prog", 100.0, "搜索完成：%s 个候选（位图 %s，共 %.1f 秒）"
                            % (fmt_n(len(hits)), mb(hits.nbytes), sec)))
                return
            if note:
                self.q.put(("prog", 100.0, "搜索完成：%d 个候选（%s，共 %.1f 秒）"
                            % (len(hits), note, sec)))
            else:
                self.q.put(("prog", 100.0, "搜索完成：%d 个候选（%d 段 / %s，共 %.1f 秒）"
                            % (len(hits), len(ws), mb(sum(b - a for a, b in ws)), sec)))

        def fail(msg):
            self._scan_state(False)
            self._lock_type(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self._begin_scan(job, done, "搜索中…（已用 0 秒）", fail)

    # ---- 未知初始值：建快照 / 快照筛选
    def _hits_copy(self):
        """撤销历史用：array / 快照 / 位图直接引用（它们不再原地改），list 才拷。"""
        if isinstance(self.hits, (SnapScan, BitHits, array)):
            return self.hits
        return list(self.hits)

    def _read_block(self, addr, n):
        """快照/筛选用的大块读。

        模拟器（FastNx）必须走 RPM 直读：堆里很多未映射页，
        `read()` 会逐块退回 GDB（16 MB/s），6.9 GB 直接拖成两三分钱。
        这里只做「能读多少读多少」，读不到的页留 0（槽位要对得上）。
        """
        if getattr(self.n, "hproc", None) and hasattr(self.n, "_rpm"):
            data = self.n._rpm(addr, n)      # 整块能读就直接用，不多拷一份
            if data is not None:
                return data
            out = bytearray(n)
            fill = getattr(self.n, "_fill_rpm", None)
            if fill is not None:                 # 复用后端那份二分（页对齐、不回退 GDB）
                fill(addr, n, out, 0)
            return out
        try:
            data, _err = self.n.read(addr, n)
        except Exception:                    # noqa: BLE001
            return b""
        return data or b""

    def _read_into(self, addr, n, buf, off):
        """把 [addr, addr+n) 尽量直接读进 buf[off:]。

        模拟器直读时走 ReadProcessMemory 直接落盘（不再多一节 bytes 拷贝）；
        读不到就二分到一页，读不到的字节保持 buf 原样（新分配时就是 0）。
        """
        fn = getattr(self.n, "_fill_rpm", None)
        if fn is not None:
            fn(addr, n, buf, off)
            return n
        data = self._read_block(addr, n)     # 实机 / GDB 兜底：普通读
        m = min(len(data), n)
        if m:
            buf[off:off + m] = data[:m]
        return m

    def _undo_set(self):
        """CE 式撤销：只留最近一步；撤完按钮就置灰，不再支持多步。"""
        self.hist = [(self._hits_copy(), dict(self._prev_vals),
                      dict(self._vals), self._scan_raw)]

    def _snap_read(self, windows, size, fkind, stop, progress):
        """未知初始值：把范围内每个对齐槽的现值存成（段表, 值数组）。

        不做内存检查——范围太大就是 MemoryError，程序会弹「搜索失败」不崩。
        """
        tc = ("f" if size == 4 else "d") if fkind else TC_OF[size]
        bases, counts = [], []
        for a, b in windows:
            k = (b - a) // size
            if k:
                bases.append(a)
                counts.append(k)
        if not bases:
            return None
        total = sum(counts) * size or 1
        # 一次性分配 + 切片写入：array 反复 append 会每次重分配，
        # 实测 1 GB 要 2.27 秒，预留写入只要 0.31 秒
        mem_guard(total, "「未知初始值」快照")     # 先预估，别等它卡死/撑爆
        vals = bytearray(total)
        done, t_last, off = 0, 0.0, 0
        for base, cnt in zip(bases, counts):
            addr = base
            left = cnt * size
            while left > 0:
                if stop():
                    return None
                k = min(0x800000, left)
                self._read_into(addr, k, vals, off)     # 直读进缓冲区，少一次全量拷贝
                # 读不到的字节留 0（vals 本身就是 0）
                addr += k
                left -= k
                off += k
                done += k
                now = time.time()
                if progress and now - t_last > 0.15:
                    t_last = now
                    progress(done, total)
        if progress:
            progress(total, total)
        return SnapScan(bases, counts, size, tc, vals, fkind)

    def _float_mask(self, oldb, newb, size, cond, value, value2):
        """浮点没法按位整块比，只能逐槽（浮点在整范围上本来就用得少）。"""
        fmt = "<f" if size == 4 else "<d"
        up = struct.unpack
        n = len(newb) // size
        out = bytearray(n)
        for i in range(n):
            o = up(fmt, oldb[i * size:(i + 1) * size])[0]
            v = up(fmt, newb[i * size:(i + 1) * size])[0]
            if cond == C_BTW:
                lo, hi = (value, value2) if value <= value2 else (value2, value)
                ok = True if lo is None or hi is None else lo <= v <= hi
            else:
                ok = _cond_ok(cond, v, o, value)
            if ok:
                out[i] = 1
        return bytes(out)

    def _snap_filter(self, snap, cond, value, value2, stop, progress):
        """快照模式「再次搜索」：边读边按条件筛，结果还是（段表, 值数组）。

        相邻候选（空隙 < 4KB）会被并成一次大块读：筛完只剩零星地址后，
        逐个地址小读会把实机的网络往返拖死。

        """
        size, tc, fkind = snap.size, snap.tc, snap.fkind
        if snap.vals is None:
            return None
        mem_guard(snap.nbytes, "再次筛选")     # 结果可能和快照一样大（最坏情况 2 份）
        old_mv = memoryview(snap.vals).cast("B")
        cum = snap._cum()
        nb_bases, nb_counts = array("Q"), array("Q")
        ba, bc = nb_bases, nb_counts          # 热循环里的局部引用（少一次属性查找）
        new_vals = array(tc)

        def grow(st, cnt):
            """命中一段：和上一段接得上就延长，否则新开一段。"""
            if ba and ba[-1] + bc[-1] * size == st:
                bc[-1] += cnt
            else:
                ba.append(st)
                bc.append(cnt)

        total = snap.nbytes or 1
        done, t_last = 0, 0.0
        GAP, MAXREAD, PAGE = 0x1000, 0x8000, 0x1000
        reader = self._read_block
        ns = len(snap.bases)
        i = 0
        while i < ns:
            b0 = snap.bases[i]
            # 页对齐：同一个 4 KB 页里的候选共用一次读
            # （筛完只剩散点后，每次只读 4 字节会把读调用数量放到百万级）
            wbase = (b0 & ~(PAGE - 1)) if b0 % size == 0 else b0
            wend = b0 + snap.counts[i] * size
            j = i + 1
            while j < ns:
                b2 = snap.bases[j]
                e2 = b2 + snap.counts[j] * size
                if (b2 - wend > GAP or e2 - wbase > MAXREAD
                        or (b2 - b0) % size):
                    break
                wend = e2
                j += 1
            rend = max(wend, wbase + PAGE) if wbase != b0 else wend
            pos = wbase
            while pos < rend:
                if stop():
                    return None
                k = min(MAXREAD, rend - pos)
                buf = reader(pos, k)
                if len(buf) < k:                 # 读不到的部分记 0，槽位要对得上
                    buf += bytes(k - len(buf))
                whole = len(buf) == k
                for t in range(i, j):            # 只处理这一块里覆盖到的段
                    sb = snap.bases[t]
                    slen = snap.counts[t] * size
                    s0 = max(sb, pos)
                    s1 = min(sb + slen, pos + k)
                    if s1 <= s0:
                        continue
                    # 一段占满整块时直接用 buf，不多拷一份
                    data = buf if (whole and s0 == pos and s1 == pos + k) \
                        else buf[s0 - pos:s1 - pos]
                    n = (s1 - s0) // size
                    if n <= 0:
                        continue
                    mv = memoryview(data)
                    idx = cum[t] + (s0 - sb) // size
                    if cond == C_EQ and not fkind and n > 256:
                        # 「等于」用 memchr 扫：稀疏时比整块按位比较快几十倍；
                        # 命中太密（> n/32）再回退整块比较（不再先 count 多扫一遍）
                        needle = pack(value, size)
                        hinge = max(64, n // 32)
                        found, p = [], 0
                        while True:
                            a = data.find(needle, p)
                            if a < 0:
                                break
                            p = a + 1
                            if a % size:             # 只认槽对齐的位置
                                continue
                            found.append(a)
                            if len(found) > hinge:
                                found = None
                                break
                        if found is not None:
                            for a in found:          # 连着的命中会在这里合并成一段
                                grow(s0 + a, 1)
                                new_vals.frombytes(mv[a:a + size])
                            continue
                    # 旧值拷成 bytes：bytes 的 memcmp 和 from_bytes 都比 memoryview / bytearray 快得多
                    oldb = old_mv[idx * size:(idx + n) * size].tobytes()
                    if cond in (C_SAME, C_DIFF, C_INC, C_DEC) and oldb == data:
                        # 整块一个字节都没变（游戏内存绝大部分是这样）：
                        # memcmp 一下就定结果，不用逐槽按位比
                        if cond == C_SAME:
                            grow(s0, n)
                            new_vals.frombytes(mv)
                        continue
                    if fkind:
                        mask, flag = self._float_mask(oldb, data, size, cond,
                                                      value, value2), None
                    else:
                        mask, flag = snap_mask(oldb, data, size, cond,
                                               value, value2)
                    if mask is None:
                        if flag:                 # 整块全留
                            grow(s0, n)
                            new_vals.frombytes(mv)
                        continue
                    p = 0
                    while True:                  # 连段直接写进数组，不建元组
                        a = mask.find(b"\x01", p)
                        if a < 0:
                            break
                        b_ = mask.find(b"\x00", a)
                        if b_ < 0:
                            b_ = n
                        grow(s0 + a * size, b_ - a)
                        new_vals.frombytes(mv[a * size:b_ * size])
                        p = b_
                pos += k
                done += k
                now = time.time()
                if progress and now - t_last > 0.15:
                    t_last = now
                    progress(min(done, total), total)
            i = j
        if progress:
            progress(total, total)
        return SnapScan(nb_bases, nb_counts, size, tc, new_vals, fkind)

    def _next_snap(self, size, fkind, cond, value, value2):
        """未知初始值的「再次搜索」：当前值 vs 快照值（只读一遍，边读边筛）。"""
        snap = self.hits
        if snap.vals is None:
            self.status.config(text="这一步的数值基准已释放（省内存），请「重置」后重新搜「未知初始值」")
            return
        total = snap.nbytes

        def job():
            # 每轮都读「当前」内存：快照是旧的，改了值就比不上了
            return self._with_pause(
                lambda: self._snap_filter(snap, cond, value, value2,
                                          self._cancelled, self.progress))

        def done(r):
            if r is None:
                self._scan_state(False)
                self.status.config(text="已取消，原来的候选没动")
                return
            self._scan_sec = time.time() - (self._prog_start or time.time())
            self._undo_set()
            self.hits = r
            self.page_no = 0
            self.show_hits(size, None)
            self._scan_state(False)
            self.status.config(text="再次筛选：剩 %s 个 / %s"
                               % (fmt_n(len(r)), mb(r.nbytes)))

        def fail(msg):
            self._scan_state(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self._begin_scan(job, done,
                         "再次筛选：需重读 %s，秒数会显示在这里…" % mb(total), fail)

    def _next_bitmap(self, size, fkind, cond, value, value2):
        """稠密结果的「再次搜索」：整段重读 + 整块比较，结果和旧位图取交集。

        内存 = 新旧两份位图（槽数 ÷ 8）+ 一个读块，和命中条数无关。
        """
        bh = self.hits
        if cond in CHANGE_CONDS:
            self.status.config(text="结果太多（%s 条），变化类条件请先筛到 %s 条以内"
                               % (fmt_n(len(bh)), fmt_n(BIT_DENSE)))
            return
        if bh.step == 1 and len(bh) > BIT_DENSE:
            self.status.config(text="未对齐的稠密结果暂不支持再筛，请勾上「对齐」或缩小范围")
            return
        step = bh.step
        needle = pack_val(value, size, fkind) if cond == C_EQ else None
        total = sum((c - 1) * step + size for _a, c in bh.segs) or 1

        def job():
            def run():
                out = BitHits(bh.segs, step)
                done = 0
                n_out = [0]
                bits = bh.bits
                nbits = len(bits)
                for k, (base, cnt) in enumerate(bh.segs):
                    end = base + (cnt - 1) * step + size
                    s_base = bh.starts[k]

                    def skip(a0, nb, s_base=s_base, base=base):
                        """这一块对应位图里一个都没命中就别读了（省网络）。"""
                        s0 = s_base + (a0 - base) // step
                        b0 = s0 >> 3
                        b1 = min(nbits, ((s0 + nb // step) >> 3) + 1)
                        return b0 < b1 and not any(bits[b0:b1])

                    for addr, data in iter_blocks_prefetch(self.n, base, end,
                                                           stop=self._cancelled,
                                                           skip=skip):
                        if self.stop:
                            return None
                        if addr % step == 0:
                            s0 = bh.starts[k] + (addr - base) // step

                            def emit(s, n, s0=s0):
                                out.set_slot_range(s0 + s, n)
                                n_out[0] += n
                            scan_runs(data, addr, size, step, cond, value,
                                      value2, fkind, needle, emit)
                        else:                        # 不在槽网格上：逐槽兜底
                            for i in range(0, len(data) - size + 1, step):
                                a = addr + i
                                if a % step:
                                    continue
                                s = bh.slot_of(a)
                                if s < 0 or not (bh.bits[s >> 3] >> (s & 7)) & 1:
                                    continue
                                v = unpack_val(data[i:i + size], size, fkind)
                                if ((cond == C_BTW and
                                     min(value, value2) <= v <= max(value, value2))
                                        or (cond == C_GT and v > value)
                                        or (cond == C_GE and v >= value)
                                        or (cond == C_LT and v < value)
                                        or (cond == C_LE and v <= value)
                                        or (cond == C_NE and v != value)
                                        or (cond == C_EQ and v == value)):
                                    out.set_slot_range(s, 1)
                                    n_out += 1
                        done += len(data)
                        self.progress(done, total, n_out[0])   # 已用/剩余秒数在状态栏
                        time.sleep(0)
                rc = out.and_in_place(bh)
                if rc < 0:
                    return None, None
                if rc <= 500000:
                    arr = out.to_array()
                    got = self.n.read_spans(list(arr), size)
                    raw = bytearray()
                    for a in arr:
                        v = got.get(a)
                        raw.extend(v if (v and len(v) >= size)
                                   else b"\x00" * size)
                    return arr, bytes(raw)
                return out, None
            return self._with_pause(run)

        def done(r):
            if r is None:
                self._scan_state(False)
                self.status.config(text="已取消，原来的候选没动")
                return
            hits, raw = r
            if hits is None:
                self._scan_state(False)
                self.status.config(text="× 再次筛选失败：位图布局不一致")
                return
            self._scan_sec = time.time() - (self._prog_start or time.time())
            self._undo_set()
            self.hits = hits
            self._scan_raw = raw or b""
            self._vals = {}
            self._prev_vals = {}
            self.page_no = 0
            self.show_hits(size, None)
            self._scan_state(False)
            self.status.config(text="再次筛选：剩 %s 个%s"
                               % (fmt_n(len(hits)),
                                  (" / 位图 %s" % mb(hits.nbytes))
                                  if isinstance(hits, BitHits) else ""))

        def fail(msg):
            self._scan_state(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self._begin_scan(job, done,
                         "再次筛选：需重读 %s，秒数会显示在这里…" % mb(total), fail)

    def _sec_text(self):
        """候选标签后面的「（x.x 秒）」，没有就空；快照模式额外标「快照」。"""
        sec = getattr(self, "_scan_sec", None)
        if sec is None:
            return ""
        return ("（快照 %.1f 秒）" % sec) if isinstance(self.hits, SnapScan) \
            else ("（%.1f 秒）" % sec)

    def show_hits(self, size, vals=None):
        """只渲染当前页；值先显 ?，再后台补上本页的值。"""
        if vals is not None:
            self._vals.update(vals)
        rows, total = self.page_rows()
        self.tree.delete(*self.tree.get_children())
        for i, a in enumerate(rows):
            self._row(a, size, i)
        self.count.config(text="候选 %s%s" % (fmt_n(len(self.hits)),
                                              self._sec_text()))
        self.page_lbl.config(text="第 %s / %s 页"
                                  % (fmt_n(self.page_no + 1), fmt_n(total)))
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
        a = self._hit_sel_addr()
        if not a:
            return
        if a not in self.hits:
            return
        self._undo_set()
        if isinstance(self.hits, SnapScan):
            self.hits = self.hits.without(a)
        elif isinstance(self.hits, BitHits):
            self.hits = self.hits.without(a)
            self.show_hits(TYPES[self.vtype.get()])
            self._scan_state(False)
            self.status.config(text="已删除 0x%X，剩 %d 个" % (a, len(self.hits)))
            return
        elif isinstance(self.hits, array):
            try:
                i = self.hits.index(a)
            except ValueError:
                return
            size = TYPES[self.vtype.get()]
            n_before = len(self.hits)
            # 不原地 del：撤销历史里引用的就是这份 array
            self.hits = self.hits[:i] + self.hits[i + 1:]
            raw = self._scan_raw or b""
            if size and len(raw) == n_before * size:      # 基准值同步删掉一槽
                self._scan_raw = raw[:i * size] + raw[(i + 1) * size:]
        else:
            self.hits.remove(a)
        self.show_hits(TYPES[self.vtype.get()])
        self._scan_state(False)          # 删到空时「再次搜索」也要置灰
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
        addr = self._hit_sel_addr()
        if not addr:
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

        # 居中到主窗口并记住位置，否则某些环境下会被主窗遮住
        self._dialog(top, "win_setval_mem")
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

        self._dialog(top, "win_conv")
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

    def _heap_bounds(self):
        """heap 的 [头, 尾)：后端给了 heap_end 就用，否则从映射表里取包住堆头的那一段。"""
        h0 = (getattr(self.n, "heap_addr", 0) if self.n else 0) or 0
        h1 = (getattr(self.n, "heap_end", 0) if self.n else 0) or 0
        if h0 and h1 > h0:
            return h0, h1
        if not h0:
            h0 = self.heap_first()
            if not h0:
                return 0, 0
        end = h0
        for r in sorted(self.regions or [], key=lambda r: r.addr):
            if r.addr <= end < r.end:
                end = max(end, r.end)
        return h0, end if end > h0 else h0

    def _mod_expr(self, addr):
        """地址 → heap+偏移 / main+偏移（都带上下界）；两边都不在返回 None。"""
        if not self.n or not addr:
            return None
        h0, h1 = self._heap_bounds()
        if h0 and h0 <= addr < h1:
            return "heap+%X" % (addr - h0)
        m0, m1 = self.main_range()
        if m0 and m0 <= addr < m1:
            return "main+%X" % (addr - m0)
        return None

    def _heap_expr_of(self, addr):
        """结果表那一列：heap+… / main+… / 都不在返回 "-"。"""
        return self._mod_expr(addr) or "-"

    def copy_hit_heap(self):
        """右键：复制选中行的 heap+/main+ 完整表达式。"""
        addr = self._hit_sel_addr()
        if not addr:
            return
        expr = self._mod_expr(addr)
        if not expr:
            h0, h1 = self._heap_bounds()
            m0, m1 = self.main_range()
            if not h0 and not m0:
                self.status.config(text="还没连上游戏，不知道 main / heap 在哪")
            else:
                self.status.config(
                    text="0x%X 不在 main / heap 里（main 0x%X~0x%X，heap 0x%X~0x%X）"
                         % (addr, m0, m1, h0, h1))
            return
        self.copy_text(expr)
        self.status.config(text="已复制 " + expr)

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
        return (addr_plain(a), self._heap_expr_of(a), o, cur, bs)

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
        """CE 式：只能退一步，退完就清空历史（按钮随之置灰）。"""
        if not self.hist:
            self.status.config(text="没有可撤销的步骤了（只支持撤一步）")
            return
        self.hits, self._prev_vals, self._vals, self._scan_raw = self.hist.pop()
        self.hist = []
        self._scan_sec = None
        self.page_no = 0
        self.show_hits(TYPES[self.vtype.get()], self._vals)
        self._apply_conds()
        self._scan_state(False)
        if isinstance(self.hits, SnapScan) and self.hits.vals is None:
            self.status.config(text="已退回上一次结果：%s 个（数值基准已释放，要筛得重新搜）"
                               % fmt_n(len(self.hits)))
        else:
            self.status.config(text="已退回上一次结果：%s 个（已无可撤销步骤）"
                               % fmt_n(len(self.hits)))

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
        if cond == C_UNKNOWN:
            messagebox.showinfo("条件", "「未知初始值」只能用于首次搜索")
            return
        value = None
        value2 = None
        if cond not in CHANGE_CONDS:            # 变动类条件不需要输值
            try:
                value = self.value_of(self.value)
                value2 = (self.value_of(self.value2)
                          if self.value2.get().strip() else None)
            except ValueError:
                messagebox.showerror("参数", "值格式不对")
                return
            if cond == C_BTW and value2 is None:
                messagebox.showerror("条件", "「介于」需要在右边「至」再填一个值")
                return
        self.res_hex.set(bool(self.is_hex.get()))
        if isinstance(self.hits, SnapScan):
            self._next_snap(size, fkind, cond, value, value2)   # 快照模式：整块比较
            return
        if isinstance(self.hits, BitHits):
            self._next_bitmap(size, fkind, cond, value, value2)  # 稠密模式：整块比较
            return
        hits_all = self.hits              # array('Q')
        base_raw = self._scan_raw or b""  # 上次扫描的原始值，和 hits_all 同顺序
        total = len(hits_all) * size      # 本轮要读的字节数（给状态栏算秒数）

        def _do():
            keep = array("Q")
            raw_next = bytearray()
            n_old = len(hits_all)
            for i0 in range(0, n_old, 8192):
                if self.stop:
                    break
                part = hits_all[i0:i0 + 8192]

                def part_prog(d, t, i0=i0):
                    sec = time.time() - (self._prog_start or time.time())
                    self.q.put(("prog", 100.0 * (i0 + d) / max(1, n_old),
                                "再次筛选 %d / %d　剩 %d　已用 %.0f 秒"
                                % (i0 + d, n_old, len(keep), sec)))

                got = self.n.read_spans(part, size, progress=part_prog)
                for j, a in enumerate(part):
                    one = got.get(a)
                    if not one:
                        continue
                    v = unpack_val(one, size, fkind)
                    prev = None
                    k = (i0 + j) * size          # 基准值在 base_raw 里的位置
                    if k + size <= len(base_raw):
                        prev = unpack_val(base_raw[k:k + size], size, fkind)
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
                        raw_next.extend(one)
                self.q.put(("prog", 100.0 * min(i0 + 8192, n_old) / max(1, n_old),
                            "再次筛选 %d / %d　剩 %d　已用 %.0f 秒"
                            % (min(i0 + 8192, n_old), n_old, len(keep),
                               time.time() - (self._prog_start or time.time()))))
            return keep, raw_next

        def job():
            return self._with_pause(_do)

        def done(r):
            keep, raw_next = r
            sec = time.time() - (self._prog_start or time.time())
            self._scan_sec = sec
            self._undo_set()
            self._prev_vals = {}
            self._vals = {}
            self._scan_raw = raw_next        # 下一轮的基准 = 这一轮读到的值
            self.hits = keep
            self.page_no = 0
            self.show_hits(size, None)
            self._scan_state(False)          # 先更新 hits/hist，再刷新按钮状态
            self.q.put(("prog", 100.0, "再次筛选：剩 %d 个（共 %.1f 秒）"
                        % (len(keep), sec)))

        def fail(msg):
            self._scan_state(False)
            self.status.config(text="× " + str(msg).splitlines()[0])

        self._begin_scan(job, done,
                         "再次筛选：需重读 %s，秒数会显示在这里…" % mb(total), fail)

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
        self.copy_text(s)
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
                emu = getattr(self.n, "is_emu", False)
                if emu and not self.n.mapped(a, 8):
                    raise ValueError(
                        "读 0x%X 失败：这个地址没有被映射。\n\n"
                        "先看 main 地址对不对（现在 main:0x%X）—— 不同的游戏 / 不同的\n"
                        "版本，main+偏移 里的偏移量不一样，换游戏要重新找偏移。"
                        % (a, getattr(self.n, "main_addr", 0)))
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
            self._show_sel()

    # ---- 自动刷新（对应 JNoExs 的 refreshCheckbox + Timer）
    def auto_tick(self):
        try:
            self._auto_once()
        finally:
            self.root.after(120, self.auto_tick)

    def _auto_once(self):
        """两个页面各自一个开关，互不干扰；只刷当前看得见的那一页。"""
        if self._can_watch():
            self._xwatch_poll()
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
        if getattr(self.n, "watch_running", False):
            self.xwatch_stop()          # 观察点自己会反复停/放行，先收掉
        self.run(self.n.pause,
                 lambda rc: self.status.config(text="已暂停" if not rc else "暂停失败"),
                 "暂停…")

    def do_resume(self):
        if not self.n:
            return
        self.run(self.n.resume,
                 lambda rc: self.status.config(text="已继续" if not rc else "继续失败"),
                 "继续…")

    def _page_overlap(self, addr, n):
        """这一段和已知可读映射有没有交集：没有就不用一遍遍细分去试。"""
        regs = self.regions or []
        if not regs:
            return True          # 没有映射表：只能硬试
        for r in regs:
            if r.readable and r.addr < addr + n and addr < r.end:
                return True
        return False

    def _read_fill(self, addr, n, buf, off):
        """整段读不到就对半拆（最小到 0x100）：能读的那部分照样留下。

        映射的止地址很少刚好是 4 KB 对齐的：最后一页只有头半截可读时，
        整页判失败就把这半截也丢了。
        """
        d, err = b"", 1
        try:
            d, err = self.n.read(addr, n)
        except (NxError, OSError):
            pass
        d = d or b""
        if not err and len(d) >= n:
            buf[off:off + n] = d[:n]
            return
        if n > 0x100:
            h = n // 2
            self._read_fill(addr, h, buf, off)
            self._read_fill(addr + h, n - h, buf, off + h)
            return
        if d:
            buf[off:off + len(d)] = d[:n]

    def _read_pages(self, addr, n):
        """按 4 KB 页尽量读：读不到的页补 0 并记下来，返回 (data, [坏页起址…])。

        整块读会把「前面一页没映射」放大成「整块都读不到」：
        内存页是从 addr-0x1000 开始读的，堆起点这种地址就正好踩在这个坑上。
        """
        buf, bad, off = bytearray(n), [], 0
        while off < n:
            m = min(0x1000, n - off)
            a = addr + off
            d, err = b"", 1
            try:
                d, err = self.n.read(a, m)
            except (NxError, OSError):
                pass
            d = d or b""
            if not err and len(d) >= m:
                buf[off:off + m] = d[:m]
            else:
                bad.append(a)
                if self._page_overlap(a, m):      # 可能只是这一页没对齐，细分试试
                    self._read_fill(a, m, buf, off)
            off += m
        return bytes(buf), bad

    def _near_text(self, addr):
        """读不到时给个具体原因：在映射里，还是夹在两个映射中间。"""
        regs = sorted((r for r in (self.regions or []) if r.readable),
                      key=lambda r: r.addr)
        if not regs:
            return "映射表是空的：点左栏「刷新」重新枚举一次再试"
        for r in regs:
            if r.addr <= addr < r.end:
                return ("0x%X 在映射里（%s 0x%X-0x%X），但这一块读不出来"
                        % (addr, type_name(r.type), r.addr, r.end))
        before = [r for r in regs if r.end <= addr]
        after = [r for r in regs if r.addr > addr]
        bits = []
        if before:
            bits.append("上一个可读段到 0x%X 结束" % before[-1].end)
        if after:
            bits.append("下一个可读段从 0x%X 开始" % after[0].addr)
        return ("0x%X 不在任何可读映射里（%s）"
                % (addr, "；".join(bits) or "附近没有可读段"))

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

        def done(r):
            data, bad = r
            pages = (len(data) + 0xFFF) // 0x1000 if data else 0
            if not data or len(bad) >= pages:
                fail(self._near_text(addr))
                return
            if not keep_text:            # 表达式就留着，下次回车可以重新解析
                self.addr.delete(0, "end")
                self.addr.insert(0, addr_plain(addr))
            self._mem_ready = True
            for b in self.nav_btns:
                b.config(state="normal")
            self._page = None
            self.render_page(start, data, center=True)
            if bad:                      # 没映射的页淡灰，不挡着旁边的真实数据
                self.hexbox.config(state="normal")
                for a in bad:
                    ln = (a - start) // 16 + 1
                    self.hexbox.tag_add("bad", "%d.0" % ln, "%d.0" % (ln + 0x100))
                self.hexbox.config(state="disabled")
            if keep_sel:
                self._restore_sel(keep_sel)
            if note:
                self.status.config(text=note)
            elif bad:
                self.status.config(text="0x%X：%d 页没映射（淡灰），其余已显示"
                                        % (addr, len(bad)))

        def fail(msg):
            self.hexbox.config(state="normal")
            self.hexbox.delete("1.0", "end")
            self.hexbox.insert("end", "× 读 0x%X 失败\n%s\n" % (addr, msg))
            self.hexbox.config(state="disabled")

        def job():
            return self._read_pages(start, 0x2000)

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
        w = MEM_WIN_W
        if isinstance(mv, dict):
            try:
                h = int(str(mv.get("size", "")).split("x")[1])
            except (ValueError, IndexError):
                h = 700
            try:                     # 以前存的更宽就听它的
                w = max(w, int(str(mv.get("size", "")).split("x")[0]))
            except (ValueError, IndexError):
                pass
        self.conf["memview"] = {"size": "%dx%d" % (w, h)}
        save = self._dialog(win, "memview", "%dx%d" % (w, h))
        win.resizable(False, True)        # 宽度锁死，只能拉高
        win.lift()
        st = {"addr": self.cur or 0, "top": self.cur or 0, "busy": False, "data": b"",
              "sel_a": None, "sel_b": None, "edited": set(),
              "flash": {}, "prev": None, "last": 0.0}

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
        auto_ms = ttk.Entry(bar, width=5)
        auto_ms.insert(0, "500")
        auto_ms.pack(side="left", padx=(2, 0))
        ttk.Label(bar, text="ms").pack(side="left", padx=(2, 0))
        Tip(auto_ms, "自动刷新间隔（毫秒），和主内存页一样（最小 50）。\n"
                     "变化的字节会闪绿 %.1f 秒" % FLASH_SEC)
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
        sb = attach_scroll(wrap, body)
        body.tag_configure("hl", background=SEL_BG, foreground="#ffffff")
        body.tag_configure("edit", background="#7a4a00", foreground="#ffd479")
        body.tag_configure("chg", background="#12572a", foreground="#a6f3b0")   # 和主内存页同一个绿
        body.tag_configure("bad", foreground="#5b6470")                            # 这一页没映射

        def flash_apply():
            """把变了的那几个字节标绿，到时自动消失（和主内存页一致）。"""
            body.tag_remove("chg", "1.0", "end")
            if not st["flash"]:
                return
            now = time.time()
            st["flash"] = {a: t for a, t in st["flash"].items() if t > now}
            base = st["addr"]
            data = st.get("data") or b""
            rev = big()
            for a in st["flash"]:
                off = a - base
                if 0 <= off < len(data):
                    ln, k = off // 16 + 1, off % 16
                    if rev:
                        k = 15 - k
                    body.tag_add("chg", "%d.%d" % (ln, HEX_START + 3 * k),
                                 "%d.%d" % (ln, HEX_START + 3 * k + 2))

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
            if st["prev"] is not None and len(st["prev"]) == len(data):
                now = time.time()
                prev, fl = st["prev"], st["flash"]
                for i, b in enumerate(data):
                    if prev[i] != b:
                        fl[addr + i] = now + FLASH_SEC
            st["prev"] = data
            flash_apply()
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
                return self._read_pages(addr, 0x2000)

            def done(r):
                data, bad = r
                st["busy"] = False
                if not win.winfo_exists():
                    return
                pages = (len(data) + 0xFFF) // 0x1000 if data else 0
                if not data or len(bad) >= pages:
                    sel_lbl.config(text=self._near_text(st["top"]))
                    return
                render(data, center)
                if bad:
                    body.config(state="normal")
                    for a in bad:
                        ln = (a - addr) // 16 + 1
                        body.tag_add("bad", "%d.0" % ln, "%d.0" % (ln + 0x100))
                    body.config(state="disabled")
                    sel_lbl.config(text="0x%X：%d 页没映射（淡灰）" % (st["top"], len(bad)))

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
            self.copy_text(txt)
            self.status.config(text="已复制 HEX：%s%s"
                                    % (txt[:48], "…" if len(txt) > 48 else ""))

        def copy_addr():
            a = st["sel_a"] if st["sel_a"] is not None else st["addr"]
            self.copy_text(addr_plain(a))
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
        menu.add_command(label="计算 heap+ 表达式", command=lambda: self.heap_expr(
            st["sel_a"] if st["sel_a"] is not None else st["addr"]))
        menu.add_command(label="添加到监视列表", command=menu_watch)
        menu.add_command(label="制作金手指…", command=menu_cheat)
        menu.add_command(label="读写追踪这个地址",
                         command=lambda: self.who_watched(cur_addr()),
                         state="normal" if self._can_watch() else "disabled")
        menu.add_separator()
        menu.add_command(label="指针扫描这个地址",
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
            try:
                ms = self._ms(auto_ms)
            except Exception:                 # noqa: BLE001
                ms = 500
            now = time.time()
            if auto.get() and now - st["last"] >= ms / 1000.0:
                st["last"] = now
                draw()
            flash_apply()                     # 绿标到点就消失
            win.after(120, tick)

        draw(center=True)
        win.after(120, tick)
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
        self.copy_text(text)
        self.status.config(text="已复制选中内容（%d 行）" % len(text.splitlines()))

    def _show_sel(self):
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
        self._show_sel()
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
        """勾/取消 HEX 时把「值」和「至」**两个框**都换算成另一种进制重新显示。

        只换算前面那个框的话，「至」里还是旧进制的数字，看着一样实际差一个进制，
        反手就被当成另一个数去筛了。
        """
        if self._is_float():
            return
        size = TYPES.get(self.vtype.get(), 4)
        lim = 1 << (8 * size)
        now_hex = bool(self.is_hex.get())
        for var in (self.sval, self.sval2):
            txt = var.get().strip()
            if not txt:
                continue                 # 「至」空着就保持空（不填 0）
            try:
                v = int(txt, 10 if now_hex else 16)     # 切换前是另一种进制
            except ValueError:
                v = 0
            if v < 0 or v >= lim:
                v = 0
            var.set(hexs(v, size) if now_hex else str(v))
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
    root.withdraw()          # 先把空窗口藏起来：不然搭界面的那一秒会先闪一个小白窗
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

