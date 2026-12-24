#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Switch 内存搜索 / 指针回溯 / 金手指（实机 Noexes + 模拟器 GDB / 直读）

import bisect
import ctypes
import ctypes.wintypes as wt
import json
import os
import queue
import re
import socket
import struct
import base64
import hashlib
import io
import tempfile
import zipfile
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
APP_VER = "1.4.3"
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

# 内嵌的 ASM 更新器源码（Interactive ASM Cheats Updater 1.1.4，GPL-3.0）
ASM_B64 = (
    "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"
    "AAB1dGlsaXRpZXMvYWVzMTI4LnB57V1rjxvHlf0s/YoOjGTI9UjoN9mCx8BaVnYDw0kQeQMDs5NBP6olWiNyluTIoyA/fqvO6TrV"
    "zXlotFpnkawMhOY063nrnkdVuztfRH+82pro8v3+9WYd/euLl0m6jFZvLy/MW7Pe1/vVZv34i+hlu9qa3ffHURoni8f9dvM22u23"
    "V+3eFd1s99HV+rJu30T1Lrq6PI7898s3LNus1vWuXa186dfm+mLVv3dFXl8f28qjC1evr1np+fb95X7z9Pnq8rXZ+pp2gJNf/2O/"
    "uvC/Pd9crfdm+/hxZ/pod73ZznbJcbRL588eP6p3O7Pdzy7M2l6cRycnEb6m8/njR1uzv9quo+bo6OlPm9V6dnr5Znb0zdFxdB39"
    "JXo/j/rNNro+fh+t1tFfV5e+0bP548fthW3Xjen5N89tJ0dHR89xxdW4NFv7r7er9StXILIlopZT2difENjdU1vj8eNHbrzn56v1"
    "an9+PtuZi/44emPeH0erd27oj9yVp7XZRSeupRfPv5nZX+24H616zMIWi351EvliT5uLTfvmfLf6q3G1H23r1c5Ef64vrsyL7dZG"
    "5eh3f47eXu32UWOijY2ULRj9+sdfHUW/vq2NuR/B6p0dwOrdMF6zbt0KDMPt6n3txnvy+83aYNB2Zi9YZBftNm8NirgQukC83XQG"
    "c8ccbMOrXeRqYrzoZ+jR/r252tu/GxT++fXqgi2hpB1DE40mPozpnIM3bTNDFrjyp8/i6yQ+Q0zdjNDslyduGo069X9gqCfo59RV"
    "e3Zmrw5ZYusNEejMByPwrXlYBNwqul/nty/BHcv4LdrbRevNPqovVq/Wpov2mwj1sKq/Opp/YoTtHBFhgMkPbJj4KMyjCM8R4lGE"
    "XRPqdFTw4YHemf356t0Q5wET/0epHwD/w58+BPgf/vTRgF9v1q05tiPr7Zxtl3HAv/3dXrCf/gLK2kv4t7+4M+bNjNXn9wC13W9D"
    "ntpQ2r8nCeL+HqJqv4Y1OUQak/YePEw6GjcybgDF5lpsOwM2McxDIeCoBpZ/ujY/z8rcas3W9KvrkxCT0/jZ0gHdRndVX5y/c6t/"
    "MgQl+vrrKJ/Pb5AqWvNxPsaV7//w7Ytzu4h2dOzxxA/CVedgmzf77R/R/zBk+6vr8MZ0/cDys+hLX+jpfnPevN+b3czO4qhZvTqa"
    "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"
    "MEw3O+rFFRIb6EbzaO/Y1GvolhdTCuTbXck2m5fuYvb2+jXLKDO9fKV8q6B2NcVyNCxU9BxJFR3pp5Rqq16q68qs1Wn3n4MNEmxO"
    "S3G7nmI2jpHmooYo0Yn8kVS4MDyQjYPv6yY8RBqVa3a+Dfu0vlX7tJT2Kad5fdv6/nlsTR6tGmAlXykdgN/ETwWcEbMhJWtUHkLi"
    "2TDv/Bj7N4n9S6mwl6eNpPaLif12Xex/YVYuL6+4kpF/IlOZ4kxpC6/rzXdCLzD0o47VWh7rTagTZ25iLE1aMdJCl39Uk2PLes1e"
    "BWsD8e1Ig+tGGpV2q8H1QX1lw+r4XqLoWtWNKo+BnIGAOWv2wrApjax+id2sPPHiMdNusUI8HK2iiLk14NltTiGYNlyRVpZvWLPB"
    "olPN5pGHJSu6z2xaTePJs0AayHS1TgpasEEeM4BWggk8lMk5JeIxZq4XpM9qBotgVHmel5pB6I9K3YXDBn0yUppGep3bxtpbDz2C"
    "tli/AU9rHpeXhGuRtmzLn2CPE0wef9gInUOvwymbuAOiGEILFh1CO5dkU+nxA3IExnEfuZ7vDuhjprJ8Ss8D1EzIjwUwzMP9/Iye"
    "Icil8Kj0qYQhWx5cUbaq0GtKIIV4w2vACdITR71+dVauF9Wcir7zibrOT2TUmk8pJMHcM+uh6APFbqlFMQRKRE43oxiQC20eBASm"
    "gLpaeeKjNgtFLQEHReCkilhwK4WmCHaCqffk9FY8DcbYsAX7a5WFRfkpdjZ4ezFVfX3xLFYW9zgHBSZ4nNljth1GTXxgyCbIkqp0"
    "56AIeivOHpSJtUloBZkYcvWY8JOfapLlbYlP5cXOSlZNNUrOAVmEgmAq1UAmAwlZSjb4uayHyrDI4XOyRGiODwks4+mK0KCClNUz"
    "BbxCl1Usgu+wOCTuZiptTipvKElthdlkOdgQk6I6Jirqx9q4xB+7kKSQ702CsJ8/QQggayaIogLjorNYhBVqlhcLLyZtVD1ge91U"
    "IqYMu99QcMtXwC9X2pCmim1Go31ps/RdSBMvIDVs85nmxzTxQ04T6wUirj9csSjTI65oDimrNDx8k21eBijpRLkudMX+g3R/QCBm"
    "JT+m+jnjWhEl3wmreJwkZAmBUtytkTgeOWkLWpobvjsbjFy07Cy3WRmInXq543Su2PapMY2qiPtMw/0apIz8FCUi52eB3ASFgQ/P"
    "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"
    "i9VI9WTcjcfLfru/6gMv91eHcXf5ZDRI45A20xlE0NELWTeZZK3zwAPjuJOxBhCFFrTdz1qtII0HvZrXi7POWtxtIXe1Nvvd1TjL"
    "0cE/WAi72gJo3rKuNPlKnqGIVDGlWLSjdagL8469UEvF47FYCl5wpYqaWACqKJ+guPKp7PLmuJ/FrL8b6Srfv34P33jLy54P/0vG"
    "xdOTQ58rVo6OnjQBVKt55TDkLY9jkAhj5N4uad9C2rMgOSxd5mhp6T1HS1qqRKU3mKRrChIjYBZE+F7vMWC7dInIyHp3sjEKouF2"
    "i0nM6BLO6Wyt5nUG6fKZ7RNDnJMgW/vDbjzMlhfDnO+KbwEB9N8unDvLXoQcD8J/0WSQsSFJ2t+WhqSf9odpFg07cQAfKd8LM0Uc"
    "E4RQX4u3grD8yr7IWNTVpmn3z25dgCY6a97uf7678/13vvj0tVvP/u7m9Z/dvP7M7vXXdp5/d/eNt3Y+emfnpae/+PS5mz/4w83f"
    "/+DW5z+89dYLu69+eOPjT8jwffHpCzd/8u7N/7x+8/qbRaUvPr12910XHzt1tnXhWDHM+hZvXH9p57P/2Ln24q3Pf7n7Erx5buf9"
    "X+6+/on3gLf77lu7P3hz5+fvArjd5//DQ7HpQeHdVz64ee253df/cPddK0fPth49fzRvhFDhXi8IvQNHvHaSDAC7nefe3n3lvZsv"
    "fbDz+ru3vvvZjY9fhL8B3N13YcXWmaOnznK188rBIGrHgxpps4UUA0i3/nj91vt/33n72Z1nvr/z3s9uX/3VjY+v3vj4dzs/fsE7"
    "e+Gct/PDF6AHOy//+uZr39v5499u/ektXjq18vXrWLLFRnRubo5f1Dyot/uLz2998nugC3kx7+28/Ed4tfvi/4ZvN3//ys1f/IUj"
    "8nMFOW8/+wKU2X3uh97iwmjLo8NIB+IfV5+GdvgJKknDUTQGfq5599+/vsnzWhuEgre+WR8lo8CHJbrVRunr39tbwP/5oTSre2NY"
    "PaBGvuKexOcgB95eXW6DtGh3lxdq3lp/FZaL1bUsW+t31oewSC0vyODIyl9CQ3IEZTsMW2EC5fzWT71hkpERlWYOqX+pHaHkYKUF"
    "mP6leJz1O9EAV5kcifr2pX68WQPChgZosFgPe/3VyTgO1mLsFsiGvNC93ko0vASKx+3rP7v1/tu3/vjR7p+evv37n+188pvdXz61"
    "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"
    "jmsFMqLoPay2/rdIPCM5qRgC70lz/ymKhtUeREwyin612jg0JD5fleXf8mj8fAHHz48mAUuGW5QsgtrCw/yjcZJRFOS3xdmYFKHI"
    "CfsF3ubwc0IfACbxrM138Sqh7ZMg4txd2HGhVpZ6hWBfZwr2F0mwE5Aahnb4EVyIgcTLRlZsvmukvM2bc2/NffR87ULebokgkEYg"
    "bZ54PEZaLhq7PZUecDxbqiTjDCk71TCiTItVSFpKQabMKZDEiEhu+LLY08s5Us6K2gw5yNhGzC3KM5CCuMWMs42vyJAQZ3tYxNmO"
    "YrWqP4kXsKV/vIGANeJsD4QnxMlTeNezXMx/YdbR/geKf/ekmAFLxY/Zz+nuJGEqDFf3cdp3UMhUbJjqJi2NKI2A3KI5rUnEDIrN"
    "r3ITC/BjtViNX8gCo/2+HNovGbfqWMVeDwkN5RR2f/0FQb/YA2PzximNfxX72jhEUHyWe5+ROR2KXx6N71EBhz2DHPZZxy57qtVC"
    "UjprhJSm8O5ySGnAcIF3cvhunn9CPtOh6tt4Yl1MlND8ok3Led6NJXVJ9ZHrSOrdKDFAk1OpryLpvJmE9dGFZIQrTb+CJaznTxTP"
    "jrr8FNyRyWygvXZ6Xr6rdgpRgbzo+2KE4Jl4WB7Q/42csMNN5iedpsncZvlXTOaP2qMmc6b+5MThJnHTc3wX3eY0Usko5ZWCkwQn"
    "yTMry+W+iLZFOdeYC7TXiDg+NJk2yoC2+cJEvlVGNA+O690q9Y/jhLhMOHVQn0eXvMwaC6KYvj+ZKXPqVTTL7SuThaX+dHLMUgel"
    "SkFDprVOYwbtQBqMt9gZ3V9IHAQY3U8/MkmYK42vRi31/HhLHeJqmK2Ouyk75opNf+rUoJvSIQpIBdFKPVdh72BzIMrjKfUIax3D"
    "K4xzor257BBz3zIZ7iQ4y+Npb2hBpKoEbiJzPUp+7zRAc0tlmLvUw3sFF7PeQWz3T9zdxH3Hsd3I9HxB+4nJPKV7DnkVLX0qk93O"
    "wKy821GUiOL6hOrQh6VEioPdILu/qj8wkVkcAsA63nejnDhuePo9YUrRZZPcicL1TlfMHkcDLrbJl7CpL2xyJ9nkGaxBQHurpbxg"
    "Zx7CVafxTjdQsRJN8lcZecuZKzRr4rIxblS67NWyTBr8drbIg1BgtUomwenNpWF3ilXd2JnCyFy5P44JB6M+S3YZIarF0EOGlQxO"
    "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"
    "E3kPkR2udohWw5XpVrjEq2VJ4tDCgGtLTscAVkMMJCvRxCFWa8sPnKjEVc0At6MpOnwsvkKAjcOfRX2iPFGS1zqr92e+uPEsNYa1"
    "/By+hp+3+/k5cQU/pyzH57Ltw78nfwZvlz+318ifpCfkz91L5c+9j+PPP30nacdZLoeOF+vlr/vFxrMc2J4Xv8ttkbJtSYekzzTH"
    "C/zxxe3YakvaiE8+eFtSvd2jbUk77G+17gVPNznaNn7X7k21rRZZA4zr2G7uwHaqvV2TgdayOiBg9tjySWVyMguAdOhuGpesd2/D"
    "UVD1esu7rOp1VYJsm01+vno3R5u2csCl/ybW07UW7JLJpwf/VQKx32hapq9ocrgOStqpL/hRZ9ZBdYlVM0M/Hi15eOrPjmX6hhT8"
    "h+MaHxn8GMePAn6U82MpP1aE3uDZmySZDqMUPR3YHRkWu+/KqfF70hJOv4SLXuJFac2GM+hk+rir+U4uL18JrdU74r/bz9/VzJHs"
    "H9KYUhoMa2orcLGrmda1H5lzgCgHw+6u5m4yhWTE3uAfBdZmp9UFwx71e+AT+6KqfeG+8EtdPEXm1mwedrXm9a7y5MHXyWpsbOLN"
    "R9yxJl4ZfyfE97E3/BetX4v/mKY0nDRmW3brz3Q+5pC+Ezpc8WMdepDSr0tSnPUGBh27WtX3n8sVP3LCrZaMtwqBiTIltMGNXa6V"
    "Qy/p64fgVUKr4NE8poc2eLpamUjjf1J/9UOXYsVepj8z6zKYJEx4MJ5Z7AuG0WHPlKDrnvnGuNCqccGr3D66TH9QP+lF392JrQ5u"
    "7fLa/fzMfm5+zM1nMkIbxq3cGVrlDf/KvnQ36ChCDzv+p9f29Lu2p/+1PYnX9kQqeeGe0Kqe/8Azu/td193/uu7E68Ll6qsbdkl/"
    "Bi3mC63iCEaL+SKW/up7n23d9z6vdUF7Mnoi9JwO1VH+YeTgejjYqgXbNLULw+mwjBG6I5rDzks/Cf7ZFR39vJyG0nr4s4Mf+fg/"
    "A/8fx397jOzgxRK/K3Ivew/a+GbCr9ixABOG8nW56xw1/OwB9l1HbEj5U83jeJCsvdtKoo2l0Vmzg2e1wCU55Q6GZQ7jUfF7EG61"
    "8+4bl37Sg0c+xGftwIeF/934730g4VkV2Vjfs8l2/+dK3NfvXbraOBX8+sOzZvOd1GbggppSdTWbzonwOM9PdFcy/s/y4aMyAx+L"
    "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"
    "jyec+jLP+jU/+A1O1Y9746d6P/fspQlnv8UT3+QHv9W6rV/29r3ucLQdTpXLxC/gjW3PU5cR+RG1/f3rfMx796cH16U6/CMkuDPS"
    "MiAn2xwjqP40F1O+qJ5cl2YGvBDhg9HP2Ue6Ar7c4tRVozGY/EMqayUg8fx5ESU45rWEY1b/0jwemuY1GBfZ8TNmAPg95rQ0LBmR"
    "lLbiTgZWzXU+84z+q3WpGBhw0hmLus2D8I4xrZIRR3Oa1z6xBAnQDaf9+XrjRQqkfSud5kmEKPJQyfR18TtdrohOQHyG09Ocn8Zm"
    "LevJ2pe50KPdmrmoO7yVB+HqxZ2IiM0j3XV0w6qkV/gH48ubfcRs7gp0Zu3FuXn7Vn/DRCLMVzyOObjunLmG09qM5qgut8xHKbD4"
    "pqf938IN1tTgeNxlUXckc671XxkKpZhAaUp/Fk7Fj40aDsNLP/woXhuvl316uoa1Dq+4x1+OBwqP4vhJaMpHzklTWjeK2BdfYCz1"
    "GaEF+rjWt7BzgC/rasTLDU915wBP1roeuArY3OE5clBq+GH+jYpDjTMKY6CWsSGROgjSQ73y1nyP6lVhGDfCMPBPkDEw1gykYS5P"
    "Cq7zRhmJpGbnsf7wiXqaZ4riI+O/TufIuFknCj75PoTEP49gC0DrqozfnVfZwvyiN1PNbmPd+7YaZg1kh7SBVzyQBgdtpfVtntoi"
    "Tw4VJBWP4s5uinxdlpnAMOsc7lo7YjG8+1/GN0gTqiDMe07NDXjr9ErgQ1eolsNZD/CtIct7P7aHZWCA9Qu5QMSLw1cOs37IrS/w"
    "ciemyeVctSMWULSgdV5m63zRwql4J9wfAeS9w+33grpk5fDJO41A/FVGckfrTS2yy+swA7QEcPoPh8ffbQ68mlVmsjm5yprzGKPs"
    "PWZydJxZ4uWHhx9unED4VFU00IOI9fHH2G/pZuuSxXta7OnrhcHirazCKLvDDHD+jzTXpeItR1pt0+L9FC2Mz2BOb/9f1My8lNe5"
    "+kQIyefFl+OzMsmcnRZJeoUTUv/VGQxO8xKJpzv5XvM9Zql3x0+b/AVmKVf8XL1RHL3ciRy3d+Q75m53XufKJLPVCHSXz41Osv7y"
    "MYdjN1o/s9ST1amlRJ7Ou1C33L7WLVXWiEUS2tUb/lGmb4/ZihkxGA94wWzN2oXrRVy4Fky6uuTa3gUGg1Kw86yrhTIRdzHCfwhX"
    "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"
    "+B+N0pfjl3YQYu2lNXwW712VLXHsjNKZpAuRLlSG+8vwIBkeIcOTp01QsnMzlWmx05RcvEeAg5LxQ3tWhAcV4If8FD95Wjwfnig+"
    "Ozed/RmDhw2jL9EclJUOlwe3Dm4ZxmMoepz222uZSjQe/Ue0Idp9PMz7bxE/k/fe/6f/Wa77H+T5t/yC/0n4Iv7Uf9EN/rum2OT1"
    "7/ML/73zP+n17/sL//W8lv/jx79w05P2ouKnni5xlKqbnb/69ZZnfvPbrdt+9/vtz/7Hc8/v2PmfL/zhjy++9PJ//emVV//82ut/"
    "+evfdv33G2/u3vPW3n1vv/Pue/sPHCxzlVccev9wZVX1kaMf/P3Y8ZraEydP/ePDj+rqPz59puGTTxvPnvvs/D8//0Jr+tJ94auv"
    "v2m+eOnby/+60tJ69bvv26BWU/HxNRj9/ANMgUHBId26m0N79OwV1rvPTeF9+93c/5ZbB1huuz0icuAddw666+7BQ4bec++w+4ZH"
    "jbj/gQdHjhodDXr4uJi0xbiMzFyalb3ssZzluSvyHs8vsNpWrlq9Zu3ceeAlXfTjz59Yt37Dxv+32///+/6PjRsfnzBh4qTJUx6e"
    "mjjtEchzJ8+cNTtlTuqjov9//Pn/J/rfhi+DTmfftUPche/bIXgBynYIno+qHYInoG6H4AFo3CF4FrQd4o68eYfgCWjdIXhIlJ3i"
    "jt60U9zdhwISrSV8p+AZsOwUvAWDAOk8MWynuMMfuVPc3ccA9qJv8E7BC5G0U9zBzwEkGs8iQKJtZe0Ud/t5OwVPweqdggegcKe4"
    "+y/ZKXgjtgCStMn2nYIH4oWdgvfgFUCiW+3aKXgQSn4neB327RS8C2U7Be9C1U7BM1EDSHc9dYD0EW7cKXgVtJ2Ct6EZkO7CWwH5"
    "ruU/4/jO3AT4APUD4IPUD4BER7IAjqJ+AKS79GGA46gfAGOoHwCJjjYJkOhoSYB02JoDOIH6AXAi9QMg3a3mAU6hfgB8mPoBkL79"
    "JYCPUD8A0r5gO+Bs6gdA2gO8Avgo9QMg7dj2AW6k9gP6YAIcAvQFrAE0AJ4BJF0ftN/wA9QQ9ge8DBhAE+YFzAvAEMBAQDqLBAOG"
    "IxwCGAnYDXAYYHfAMYBmwEmAoYAzAXsYxd6mJyDtbXoBLkJ8GGAOYG/A1YB9AIsAwwG3APYFfB6wH+ArgDdT/YD9AcsAbwH8APBW"
    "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"
    "7g2L7ePoMHf4NtOnNsWIZuq5B4FZVRMSy0wfpBTmnxm6wHTooRHFpSfe+snmZBl0cvc0IM8P7JSBnLG5l+M5ZVPCefqy477Hdd0m"
    "frdmATGtrNOUS1GTz8ZvPPJgyiCD5ErdHoBNj0tHh0fOqFz76Ab9ZlNkYJy3cuHZqhF9bvvdZor8PvTr1mH68PQRsY96DhkfZzHu"
    "8MMnY1v+dT+MrFKoUo3S5x+RvXJta9P1luvIspUvO+/c3IkLFWLqvJ9xoq/h+QF7f3959+agTUujb7WoXPfH4PGtN3bYfu3gwVdt"
    "VhLRy073f1Kwqs/YFRzR9tWBZbbmePzlOy6XT93upu4w/M6en8Y+eBm38MKjLaN8+hqwgx+5CH5Ypr/W+rRwH3PXJXO3k/LAlsgt"
    "hVzEVPvM13GnBhTnl4yvqEvfPZ4+v+vAsPzwVuvXr0BOeYxifzrxbS12w2dg1a1JZ7pav2kx2/3bCWU7rk/3vGu8buvaWCSRqbQQ"
    "RfXPpabPDE9EBVmanMLmv90Zb/71Hu935KonPTqgfTxbtTHYRDPv7Y++S4zzc92QlVbJRp9+3m96SmDM0rZdO93afWiL035zrx2L"
    "d5K/uShXrtp+547k/ZUXJQnSKan8epJk7TqvZ7vKzznsYgl84Nno4vETf2uWvta77rlB3ua7PqlUd9Pr26PnuR290b7IwHK+di1V"
    "7lPls//BoLcWzftuG3ji7vWdLQf/HrhoWvWRS101IaXIDx02PYy9X/D8675zZwuS3iIu6O3LK5PYyamP+5rPCPGsVTg9y3qxpHVb"
    "s7Bkz+j0tj39NWYSpmXipIKujlvxp+dv/pQpO+bi7PnmWrjRwvwsidG96b+v8skLyA3cUXZz/u3fFFkBoTXJx9cUmE24emqxo0Aw"
    "pmZV2NSzG77uWNuS6/+iaNvWuC3dT6TNGbW5oG+UqWqW2/oTWWan0wfJPc/vUmzIPvo+Y7K8q6eTvNBMnbnsvRa7MfrYvFXmLn9Z"
    "FfSr+5V4WDK/eZjFZanV+2cH1bt3HsmN/MPY+oSoRDU7Tmtm34irc2Cv352U0vfR1RbjvKN+7ZS+p9/I3tculUt7v/+136XFdma9"
    "dpV0P9zpmGFen4Jmhy882fdN+YAW6y9Iy88s8X4oSxiWuyTdr6/SpYvhQvMHJ9+bvftg1HbKuPF/YVdDJnvdPRLIL/AG7B1v1VJS"
    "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"
)

if getattr(sys, "frozen", False):      # 打包成 exe 后：配置/历史放在 exe 旁边
    HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    HERE = os.path.dirname(os.path.abspath(__file__))
CONF = os.path.join(HERE, "SwitchRAMSearch.json")
CONF_OLD = os.path.join(HERE, "config.json")     # 旧文件名，只在第一次迁移时读


def resource_path(rel):
    """打包后优先用 exe 里内嵌的资源，否则用脚本旁边的文件。"""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        p = os.path.join(base, rel)
        if os.path.exists(p):
            return p
    return os.path.join(HERE, rel)


_ASM_DIR = None


def asm_src_dir():
    """把内嵌的更新器源码释放到临时目录（按内容哈希缓存，只解压一次）。"""
    global _ASM_DIR
    if _ASM_DIR:
        return _ASM_DIR
    tag = hashlib.sha1(ASM_B64.encode("ascii")).hexdigest()[:10]
    d = os.path.join(tempfile.gettempdir(), "NxSearch", "asmupd_" + tag)
    flag = os.path.join(d, ".ready")
    if not os.path.isfile(flag):
        os.makedirs(d, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(ASM_B64))) as z:
            z.extractall(d)
        with open(flag, "w", encoding="utf-8") as fp:
            fp.write("ok")
    _ASM_DIR = d
    return d


class _DeviceMain(object):
    """从设备内存抓到的 main：字段和 MainNSOStruct 一致，直接给内嵌更新器当 NSO 用。"""

    def __init__(self, text, bid, label):
        n = len(text)
        self.file_path = label
        self.ModuleId = bid or ""
        self.mainFuncFile = bytes(text)
        self.textMemoryOffset = (0).to_bytes(4, "big")
        self.textDecompSize = n.to_bytes(4, "big")
        # .text 之后就是 .rodata，不再有 code cave：起点 = 终点，等于没有
        self.rodataMemoryOffset = n.to_bytes(4, "big")
        self.codeCaveStart = n.to_bytes(4, "big")
        self.codeCaveEnd = n.to_bytes(4, "big")

    def process_file(self):
        return True

    def has_code_cave(self):
        return False


class _AsmGlobal(object):
    """内嵌更新器的配置：工作目录放临时区，keys.txt 从程序旁边读。"""

    def __init__(self, language="loc_CN"):
        import importlib
        work = os.path.join(tempfile.gettempdir(), "NxSearch", "asmwork")
        os.makedirs(work, exist_ok=True)
        self.root_path = work
        self.back_path = os.path.join(work, "back_up")
        # nsnsotool.exe 跟源码一起释放到临时区，解压压缩过的 NSO 要用
        self.tool_path = os.path.join(asm_src_dir(), "tools")
        self.log_path = os.path.join(work, "log")
        from utilities.logger import Logger
        self.logger = Logger(work)
        cfg = importlib.import_module("config")
        loc = cfg.localization.get(language) or cfg.localization["loc_EN"]
        self.title = loc["title"]
        self.hints_map = loc["hints_map"]
        self.btn_map = loc["btn_map"]
        self.msg_map = loc["msg_map"]
        self.wing_length_default = cfg.preference["wing_length_default"]
        self.extra_wing_length_default = cfg.preference["extra_wing_length_default"]
        self.max_shown_address = cfg.preference["max_shown_address"]
        self.code_pattern = cfg.code_pattern.get(language) or cfg.code_pattern["loc_EN"]
        self.supported_package_type = [".xci", ".nsp", ".xcz", ".nsz"]


DEFAULT_IP = "192.168.0.0"
PTRDIR = os.path.join(HERE, "ptr")      # 搜索历史：每个游戏一份，自动追加
READ_CHUNK = 0x2000000     # 实机一次要 32 MB（服务端 8 KB 流式回；实测 32 MB 已接近上限）
# 指针扫描默认参数（对齐 Breeze：search_range / last_range / num_offsets / depth）
# 对齐 Breeze 的 ptrscan：depth / maxoff / maxnodes（默认 4 / 0x800 / 40000）
# 它没有「每节点候选数」，也没有「末跳单独限制」——hexmaxoff 对每一跳都一样
PTR_DEPTH, PTR_RANGE = 4, 0x800
PTR_MAXNODE = 40000
EMU_OFFSETNUM = False         # 模拟器按 Breeze 的语义：不做每节点候选截断，只用「每层节点上限」。
                              # 以前这里是 True（Offset Num=1），会把正确的路径剪掉——实测同一地址
                              # 0 条 vs 50 条的差别就是这个开关。
PTR_NUM = 1                   # 「候选(Offset Num)」输入框的默认值
PTR_BUDGET, PTR_CHAINS = 120, 50
TAB_PINK = "#FF346F"            # 选中页签 / 列表选中的主色（统一色系）
EDGE_LINE = "#d9dde2"           # 输入框常态细边框
EDGE_PINK = "#FF9CB6"           # 输入框聚焦边框（和滚动条滑块同色）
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


# GNU build-id note 的骨架（namesz=4、type=3、name="GNU\0"）；描述长度从头部读，
# eden 内存里是 0x10 字节，常见的 ELF 是 0x14 字节，不能写死。
BID_RE = re.compile(rb"\x04\x00\x00\x00(.{4})\x03\x00\x00\x00GNU\x00", re.S)


def scan_build_id(read, start, end, chunk, stop=None, retry_partial=False):
    """在 [start, end) 里找 GNU build-id note，返回十六进制；找不到返回 ""。

    前 16 位（8 字节）就是 Atmosphere 拼 cheats/<bid>.txt 用的那个值。
    retry_partial=True：读失败时把「失败点之前读到的有效字节」接着往下扫（实机 READ 的语义），
    否则直接跳到下一块。
    """
    keep = 128
    addr, tail = start, b""
    while addr < end:
        if stop and stop():
            return ""
        n = min(chunk, end - addr)
        data, err = read(addr, n)
        data = data or b""
        buf = tail + data
        for mt in BID_RE.finditer(buf):
            size = int.from_bytes(mt.group(1), "little")
            if not (0 < size <= 64) or mt.end() + size > len(buf):
                continue          # 描述跨块：tail 会把它带进下一轮再匹配
            bid = buf[mt.end():mt.end() + size]
            if any(bid):
                return bid.hex().upper()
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
            raise ValueError("不认识的符号：%s（只支持 main / heap / alias 和十六进制数）" % tok)


def load_conf():
    """读配置；新文件名没有而旧的 config.json 在，就读旧的并迁到新名字。"""
    for path in (CONF, CONF_OLD):
        try:
            with open(path, encoding="utf-8") as fp:
                d = json.load(fp)
        except (OSError, ValueError):
            continue
        if not isinstance(d, dict):
            continue
        if path != CONF:
            save_conf(d)              # 一次性迁移，之后只认新文件
        return d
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


def _heap_is_direct(n):
    """模拟器的 Heap 区间是不是直接映射可读（Lichii 是；eden 是逻辑堆，不是）。"""
    hd = getattr(n, "_heap_direct", None)
    if callable(hd):
        try:
            return bool(hd())
        except Exception:               # noqa: BLE001
            return False
    return False


def alias_heap_span(n):
    """模拟器的堆窗口：Heap 直接映射时用 Heap，否则用 alias 起点 + 逻辑堆长度。"""
    h0 = getattr(n, "heap_addr", 0) or 0
    h1 = getattr(n, "heap_end", 0) or 0
    if _heap_is_direct(n) and h0 and h1 > h0:
        return h0, h1
    a0 = getattr(n, "alias_addr", 0) or 0
    a1 = getattr(n, "alias_end", 0) or 0
    if not (a0 and a1 > a0):
        return 0, 0
    size = (h1 - h0) if (h0 and h1 > h0) else 0
    return a0, (min(a1, a0 + size) if size else a1)


def merge_main_span(regs, start, cap=0x20000000, gap=0x10000):
    """从 start 起，把相邻（间隔 <= gap）的可读段并成一片，最多 cap 字节。"""
    end = start
    for r in sorted(regs or (), key=lambda x: x.addr):
        if not r.readable or r.end <= end:
            continue
        if r.addr - end > gap:
            if r.addr > end:
                break
            continue
        end = r.end
    return start, min(end, start + cap)


def heap_base_of(n):
    """heap+ 的基址：Heap 直接映射时用堆头，否则用 alias 起点（eden）；实机用堆头。"""
    if not n:
        return 0
    if _heap_is_direct(n):
        return getattr(n, "heap_addr", 0) or 0
    return getattr(n, "alias_addr", 0) or getattr(n, "heap_addr", 0) or 0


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
    DUMP_HEAP_CAP = 0x20000000   # 抓指针对时堆最多扫前 512 MB（eden 堆有 8 GB，全扫索引太大）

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
        self.alias_addr = 0          # eden：堆数据实际映射在 alias 窗口（heap 地址读不到）
        self.alias_end = 0
        self._heap_direct_cache = None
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
        self._alive = True
        self._resume_stop = threading.Event()
        self._resume_thread = None
        self._breaks = set()
        self._debug_busy = False
        self.auto_resume_count = 0
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except OSError as e:
            raise NxError("连不上模拟器 %s:%d（%s）\n\n"
                          "1. 确认模拟器已经在运行游戏；\n"
                          "2. 确认设置里勾上了 Enable GDB Stub；\n"
                          "3. 如果模拟器开着、端口却拒绝连接，说明它的 GDB stub 已经退出。"
                          % (host, port, e))
        self.sock.settimeout(timeout)
        try:
            self.command("?", timeout=3)
        except NxError:
            pass

    # ---------- RSP ----------
    def _send(self, payload):
        data = payload.encode()
        self.sock.sendall(b"$" + data + b"#%02x" % (sum(data) & 0xFF))

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            self._alive = False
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

    def _auto_resume_ok(self):
        """只有正常跑游戏时才自动续跑；观察点/断点/调试/手动暂停都不参与。"""
        return bool(self._alive
                    and getattr(self, "running", True)
                    and not getattr(self, "watch_running", False)
                    and not getattr(self, "_watch_on", False)
                    and not getattr(self, "_breaks", None)
                    and not getattr(self, "_debug_busy", False))

    def _start_auto_watch(self):
        if self._resume_thread is not None and self._resume_thread.is_alive():
            return
        if not self._auto_resume_ok():
            return
        self._resume_stop.clear()
        self._resume_thread = threading.Thread(
            target=self._auto_watch_loop, daemon=True)
        self._resume_thread.start()

    def _stop_auto_watch(self):
        self._resume_stop.set()
        t = self._resume_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(1.0)
        self._resume_thread = None

    def _sync_auto_watch(self):
        if self._auto_resume_ok():
            self._start_auto_watch()
        else:
            self._stop_auto_watch()

    def _auto_watch_loop(self):
        """GDB stub 报告游戏停住（如未映射访问）时自动再 c；和 emuhost 一样。"""
        while not self._resume_stop.is_set() and self._alive:
            if not self._auto_resume_ok():
                self._resume_stop.wait(0.1)
                continue
            pkt = ""
            with self.lock:
                if not self._auto_resume_ok():
                    pkt = None
                else:
                    try:
                        pkt = self._read_packet_timeout(0.2)
                    except (OSError, NxError):
                        pkt = ""
            if not self._alive:
                break
            if pkt is None:
                continue
            if not pkt:
                self._resume_stop.wait(0.02)
                continue
            if pkt[0] in "WX":                 # 游戏进程结束
                self._alive = False
                break
            if pkt[0] not in "TS":
                continue
            self.auto_resume_count += 1
            self.diag.append("自动继续运行 #%d（%s）"
                             % (self.auto_resume_count, pkt[:40]))
            with self.lock:
                try:
                    self._send("c")
                    self.running = True
                except OSError:
                    self._alive = False
                    break

    # ---------- 内存 ----------
    def _heap_direct(self):
        """Heap 区间在 mappings 里直接映射了吗？

        Lichii 的 Heap 是真实可读区间（指针值也指向这里）；eden 的 Heap 是逻辑地址，
        mappings 里没有，真正可读的是 alias 窗口。有 Heap 映射就不要再换算到 alias。
        """
        if self._heap_direct_cache is not None:
            return self._heap_direct_cache
        h0 = self.heap_addr or 0
        h1 = self.heap_end or 0
        if not (h0 and h1 > h0) or not self.maps:
            return False
        ok = False
        for a, b, perm, _name in self.maps:
            if perm != "Free" and "r" in perm.lower() and a < h1 and b > h0:
                ok = True
                break
        self._heap_direct_cache = ok
        return ok

    def _mirror_addr(self, addr):
        """逻辑堆 → alias 镜像地址（只有 Eden 式逻辑堆才需要）。

        Lichii 的 Heap 是直接映射，而且 0x11… 的 alias 区间内容和 0x21… 的 Heap
        不是同一份数据（实测同址大多不同）；direct 时绝不能 mirror，否则读失败
        的地方会读到 alias 的旧数据，搜索结果就对不上了。
        """
        if self._heap_direct():
            return addr
        h0 = self.heap_addr or 0
        h1 = self.heap_end or 0
        a0 = self.alias_addr or 0
        if h0 and h1 > h0 and a0 and h0 <= addr < h1:
            return addr - (h0 - a0)
        return addr

    def _xlate(self, addr):
        """主窗口地址：Heap 直接映射时用原地址（Lichii），否则换算到 alias（Eden）。"""
        return self._mirror_addr(addr)

    def _read_gdb(self, addr, size):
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

    def read(self, addr, size, strict=False):
        """先按原地址读；失败且是逻辑堆则再试 alias（eden）；返回 (data, err)。"""
        data, err = self._read_gdb(addr, size)
        if err:
            alt = self._mirror_addr(addr)
            if alt != addr:
                d2, e2 = self._read_gdb(alt, size)
                if not e2:
                    return d2, 0
        return data, err

    def write(self, addr, data):
        data = bytes(data)
        xs = [addr]
        alt = self._mirror_addr(addr)
        if alt != addr:
            xs.append(alt)
        last = None
        for x in xs:
            done = 0
            last = None
            try:
                while done < len(data):
                    part = data[done:done + self.PACKET]
                    r = self.command("M%x,%x:%s" % (x + done, len(part),
                                                   part.hex().upper()))
                    if r != "OK":
                        last = NxError("写 0x%X 失败：%r" % (x + done, r))
                        break
                    done += len(part)
            except NxError as e:
                last = e
            if last is None:
                return 0
        if last is not None:
            raise last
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

    def _main_span(self, regs=None):
        """main 模块的连续可读范围 (起, 止)：判断「源地址在不在 main 里」用。"""
        lo = self.main_addr
        if not lo:
            return 0, 0
        return merge_main_span(self.all_regions() if regs is None else regs, lo)

    def _heap_span(self):
        """指针 dump 要扫的「堆」范围：模拟器用 alias 窗口（真实映射、指针值所在）。"""
        a0, a1 = alias_heap_span(self)
        if a0:
            return a0, a1
        if self.heap_addr and self.heap_end > self.heap_addr:
            return self.heap_addr, self.heap_end
        heap = [(r.addr, r.end) for r in self.all_regions()
                if r.type == 0x05 and r.readable]
        if not heap:
            return 0, 0
        return min(a for a, _ in heap), max(b for _, b in heap)

    def dump_ptr(self, on_block=None, progress=None, stop=None):
        """0x19 只有 Noexes 有；GDB 后端自己扫一遍（带宽 16 MB/s，堆只扫前 512 MB）。"""
        regs = sorted(self.all_regions(), key=lambda r: r.addr)
        mlo, mhi = self._main_span()
        hlo, hhi = self._heap_span()
        # 模拟器的堆是一整块 512 MB（大部分是没写过的 0），GDB 兜底时带宽只有
        # 10~16 MB/s，全扫要几十秒；FastNx 直读则很快，所以上限放到整个堆。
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
        self._heap_direct_cache = None
        return self.maps

    @staticmethod
    def _type_of(name):
        """映射表里的段名 → 内部类型号。大小写和常见别名都认，不认识的归 Shared。"""
        n = (name or "").strip().lower()
        if n in ("code", "r-x", "text"):
            return 0x03
        if n in ("codedata", "rodata", "code data"):
            return 0x04
        if "heap" in n or n in ("normal", "rw", "data"):
            return 0x05
        if "thread" in n or n in ("tls", "threadlocal"):
            return 0x0C
        if "stack" in n:
            return 0x13
        if "code" in n:
            return 0x04                  # CodeData / ModuleCode 之类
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
        # 注意：不要把这些段换算成「逻辑堆地址」。eden 的同一块内存在 alias 窗口
        # 里才有映射，而且内存里存的指针值就是 alias 地址（Breeze 的 ptrscan 也是在
        # alias 地址空间里扫的）。所以这里保持原样，只做排序。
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
        m = re.search(r"Alias:\s*(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)", text)
        if m:
            self.alias_addr = int(m.group(1), 16)
            self.alias_end = int(m.group(2), 16) + 1
        m = re.search(r"Heap:\s*(?:0x)?([0-9A-Fa-f]+)\s*-\s*(?:0x)?([0-9A-Fa-f]+)", text)
        if m:
            self.heap_addr = int(m.group(1), 16)
            self.heap_end = int(m.group(2), 16)
        elif not self.heap_addr:
            m = re.search(r"Heap:\s*(?:0x)?([0-9A-Fa-f]+)", text)
            if m:
                self.heap_addr = int(m.group(1), 16)
        self._heap_direct_cache = None
        return text

    def mapped(self, addr, size=1):
        """addr（到 addr+size）是不是落在已枚举的可读映射里。"""
        for a, b, perm, _name in (self.maps or []):
            if perm != "Free" and "r" in perm.lower() and a <= addr and addr + size <= b:
                return True
        return False

    # ---------- 等游戏加载 ----------
    def _pick_main(self):
        """选主模块，返回 (地址, 名字) 或 None。

        和 Breeze / emuhost 一致：可执行段按地址排序，第一个是 rtld，第二个才是
        游戏主模块。Lichii 的 nnrtld 可能有 64 KB / 128 KB，不能再用「≥64 KB」
        过滤（否则会把 rtld 误当成 main）。只有一个可执行段时才取第一个。
        """
        code = sorted([r for r in self.mappings()
                       if r[2] != "Free" and "x" in r[2].lower()],
                      key=lambda r: r[0])
        if not code:
            return None
        start, stop, _perm, name = code[1] if len(code) > 1 else code[0]
        return start, "%s %.1f MB" % (name, (stop - start) / 1048576.0)

    def wait_main(self, note=None, timeout=180.0, interval=1.0):
        """轮询映射，直到出现游戏主模块。"""
        end = time.time() + timeout
        last = "还没看到可执行段"
        while time.time() < end:
            if not getattr(self, "_alive", True):
                raise NxError("模拟器关闭了 GDB 连接")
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
        self._fix_heap_from_regs(regs)
        diag.append("枚举到 %d 段映射，heap=0x%X-0x%X"
                    % (len(regs), self.heap_addr, self.heap_end))
        self._ensure_running()               # 只放行一次；之后后台监听停止包自动续跑
        self._sync_auto_watch()
        return self.pid, regs

    def _fix_heap_from_regs(self, regs):
        """堆区间只以 `monitor info` 的布局为准（和 Breeze 的 game.heap 完全一致）。

        eden 的 Heap 区间（例如 0x2109E00000-0x2309DFFFFF）在 mappings 里根本不会出现：
        那块是「逻辑堆」，真正可读的是 Alias 窗口（0x1109E00000 起）。
        所以绝不能因为「堆头不在任何映射段里」就把它换掉，只在 info 什么都没给时才兜底。
        """
        if self.heap_addr and self.heap_end > self.heap_addr:
            return                              # 有完整区间：直接用
        rw = [(r.addr, r.end) for r in (regs or [])
              if r.readable and (r.perm & 3) == 3]
        if not rw:
            return
        a, b = max(rw, key=lambda x: x[1] - x[0])
        end = b
        for x, y in sorted(rw):
            if x <= end < y:
                end = max(end, y)
        self.heap_addr, self.heap_end = a, end

    def build_id(self, start, end, chunk=0x20000, stop=None):
        """在给定范围里找 GNU build-id note（前 8 字节即可当文件名）"""
        return scan_build_id(self.read, start, end, chunk, stop)

    # ---------- 与 Nx 同名的方法（实现不同，接口一致）----------
    def pause(self):
        """0x03 中断。模拟器会回一个 stop 包，必须把它吃掉（而且可能夹着上一批读的残包，
        所以要一直读到 stop 包为止），否则后面的 m/M 会整体错位。"""
        self._stop_auto_watch()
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
        self._sync_auto_watch()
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
        self._stop_auto_watch()
        self.watch_stop(sync=False)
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
        self._sync_auto_watch()

    def dbg_stop(self):
        self._stop_auto_watch()
        with self.lock:
            self.sock.sendall(b"\x03")
            self._read_packet_timeout(0.5)
        self.running = False

    def dbg_break(self, addr, on=True, resume=None):
        """Z0 断点：装/拆。返回是否成功。

        resume：装完/拆完要不要放行。None = 装就放行、拆就保持原样（原本在跑才继续）。
        这样「停在断点上按 F9 拆断点」不会再硬放行→立刻又撞同一个 brk。
        """
        self._stop_auto_watch()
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
            ok = r.startswith("OK")
            if ok:
                if on:
                    self._breaks.add(addr)
                else:
                    self._breaks.discard(addr)
            want = (on or was_running) if resume is None else resume
            if want:
                self.dbg_continue()
            else:
                self.running = False
                self._sync_auto_watch()
        return r.startswith("OK")

    def dbg_step(self, timeout=2.0):
        """单步一条指令（目标必须停着）。返回停下时的 PC，0 = 没回包。"""
        self._stop_auto_watch()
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
        self._stop_auto_watch()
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
        self._debug_busy = True
        try:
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
            self._send("c")
            self.running = True
            pkt = self._read_packet_timeout(timeout)
            self.dbg_stop()
            self._quiet_command("z0,%x,4" % addr)
            return (self._pc_of(pkt) or 0) if pkt.startswith("T") else 0
        finally:
            self._debug_busy = False
            self._sync_auto_watch()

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

    def watch_stop(self, sync=True):
        self._stop_auto_watch()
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
        if sync:
            self._sync_auto_watch()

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
            try:
                self._sync_auto_watch()
            except Exception:                   # noqa: BLE001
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
        self._stop_auto_watch()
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

    def _readable_runs_at(self, addr, size, x):
        out = []
        hb = self.host_base
        back = x - addr                  # 返回时减掉，调用方拿到的还是自己传进来的地址
        p = hb + x                       # 全程用宿主地址算，最后再换算回 guest
        end = p + size
        while p < end:
            mbi = MEMORY_BASIC()
            got = k32.VirtualQueryEx(self.hproc, ctypes.c_void_p(p),
                                     ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not got:                    # 查不了就整段交给 RPM / GDB 兜底
                out.append([p - hb - back, end - hb - back])
                break
            base = mbi.BaseAddress or 0
            b = max(base, p)
            e = min(base + mbi.RegionSize, end)
            if e <= p:
                out.append([p - hb - back, end - hb - back])
                break
            prot = mbi.Protect & 0xFF
            if (mbi.State == MEM_COMMIT and not (mbi.Protect & PAGE_GUARD)
                    and prot in READABLE_PROTECTS):
                gb, ge = b - hb - back, e - hb - back
                if out and out[-1][1] == gb and len(out[-1]) == 2:
                    out[-1][1] = ge        # 连着就并起来，少调几次 RPM
                else:
                    out.append([gb, ge])
            p = e
        return [(a, b) for a, b in out if b > a]

    def _readable_runs(self, addr, size):
        """[addr, addr+size) 里镜像真正能读的区间。

        先按原地址查（Lichii 的 Heap 直接映射）；整段都没有可读页时再试 alias
        窗口（Eden 式逻辑堆）。Lichii 的镜像是一大片稀疏映射：一个 32 MB 整块
        RPM 会失败（里面有不可读页），所以按可读段分开读。
        """
        out = self._readable_runs_at(addr, size, addr)
        if not out:
            x = self._mirror_addr(addr)
            if x != addr:
                out = self._readable_runs_at(addr, size, x)
        return out

    def _rpm_at(self, addr, n):
        """从镜像的 guest 地址 addr 读 n 字节（宿主地址 = host_base + addr）。"""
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

    def _rpm(self, addr, n):
        """先按原地址直读；失败且是逻辑堆则试 alias（eden）。"""
        data = self._rpm_at(addr, n)
        if data is not None:
            return data
        alt = self._mirror_addr(addr)
        if alt != addr:
            return self._rpm_at(alt, n)
        return None

    def _rpm_into_at(self, addr, n, buf, off=0):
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

    def _rpm_into(self, addr, n, buf, off=0):
        """直接读进 buf[off:off+n]，不再先 string_at 拷一份（快照 6.9 GB 就少拷 6.9 GB）。

        成功返回 True；读不到 / 参数不合法返回 False，调用方自己二分。
        """
        if self._rpm_into_at(addr, n, buf, off):
            return True
        alt = self._mirror_addr(addr)
        if alt != addr:
            return self._rpm_into_at(alt, n, buf, off)
        return False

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
        xs = [addr]
        alt = self._mirror_addr(addr)
        if alt != addr:
            xs.append(alt)
        for x in xs:                    # 先原地址直写（Lichii），失败再试 alias（Eden）
            off = 0
            ok_all = True
            while off < len(data):
                part = data[off:off + 0x400000]
                buf = ctypes.create_string_buffer(part, len(part))
                wrote = ctypes.c_size_t()
                ok = k32.WriteProcessMemory(self.hproc,
                                            ctypes.c_void_p(self.host_base + x + off),
                                            buf, len(part), ctypes.byref(wrote))
                if not ok or wrote.value != len(part):
                    ok_all = False
                    break
                off += len(part)
            if ok_all:
                return 0
        return GdbNx.write(self, addr, data)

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
        # 不在这里猜「加载完」：连接只等 main 出现，段表在每次搜索 / 指针 dump 前
        # 现刷（和 emuhost 一样），加载中搜索就用当时完整的映射。
        try:
            regs = self.all_regions(refresh=True)
            self._ensure_running()
        except (NxError, OSError):
            pass
        self._fix_heap_from_regs(regs)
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
        regs = sorted(self.all_regions(refresh=True), key=lambda r: r.addr)
        mlo, mhi = self._main_span(regs)   # main 全模块（代码 + rodata/data），和 GDB 后端一致
        hlo, hhi = self._heap_span()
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
                            borderwidth=0, relief="flat", background="#ffffff",
                            highlightthickness=1, highlightbackground=EDGE_LINE,
                            highlightcolor=EDGE_PINK)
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

        self.script = tk.Text(self.win, wrap="none", font=MONO, height=19, undo=True,
                              borderwidth=0, relief="flat", background="#ffffff",
                              highlightthickness=1, highlightbackground=EDGE_LINE,
                              highlightcolor=EDGE_PINK)
        self.script.pack(fill="both", expand=True, padx=8)
        self.script.insert("1.0", plan.template(self.minimal.get()))

        ttk.Label(self.win, text="汇编结果", foreground="#6b7684").pack(anchor="w", padx=8, pady=(6, 0))
        self.out = tk.Text(self.win, wrap="none", font=MONO, height=7, bg="#f6f7f9",
                           borderwidth=0, relief="flat",
                           highlightthickness=1, highlightbackground=EDGE_LINE,
                           highlightcolor=EDGE_PINK)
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
        self.out = tk.Text(f, height=6, font=MONO, bg="#f6f7f9", wrap="none",
                           borderwidth=0, relief="flat",
                           highlightthickness=1, highlightbackground=EDGE_LINE,
                           highlightcolor=EDGE_PINK)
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
        self._setup_fonts(root)     # tk 系控件（含内嵌的 ASM 更新器）统一字体
        global messagebox
        if not isinstance(messagebox, _MsgBox):
            messagebox = _MsgBox(root, messagebox)
        global filedialog
        if not isinstance(filedialog, _MsgBox):
            filedialog = _MsgBox(root, filedialog)      # 打开/保存对话框也摆到主窗口上
        st = ttk.Style(root)
        # 先过一遍 clam：它会把 clam 的箭头/边框贴图载入，回来再用这些元素画下拉框
        theme_now = st.theme_use()
        try:
            st.theme_use("clam")
            st.theme_use(theme_now)
        except tk.TclError:
            pass
        # 下拉框：同样用 clam 的 field + downarrow 拼一套，边框聚焦变粉，高度仍 23px
        try:
            st.element_create("NxCb.field", "from", "clam")
            st.element_create("NxCb.downarrow", "from", "clam")
            st.layout("TCombobox", [
                ("NxCb.downarrow", {"side": "right", "sticky": "ns"}),
                ("NxCb.field", {"sticky": "nswe", "children": [
                    ("Combobox.padding", {"sticky": "nswe", "children": [
                        ("Combobox.textarea", {"sticky": "nswe"})]})]})])
        except tk.TclError:
            pass
        st.configure("TCombobox", padding=(3, 1), fieldbackground="#ffffff",
                     foreground="#2b3440", background="#ffffff", arrowcolor="#2b3440",
                     bordercolor=EDGE_LINE, lightcolor=EDGE_LINE, darkcolor=EDGE_LINE)
        st.map("TCombobox",
               bordercolor=[("focus", EDGE_PINK)],
               lightcolor=[("focus", EDGE_PINK)],
               darkcolor=[("focus", EDGE_PINK)],
               fieldbackground=[("disabled", "#f2f3f5")],
               background=[("disabled", "#f2f3f5")],
               foreground=[("disabled", "#9aa3ad")],
               arrowcolor=[("disabled", "#b8bfc6")])
        # 输入框：vista 原生的 Entry 边框不认颜色，借 clam 的 field 元素重做一套，
        # 这样聚焦时边框能变成粉色（和文本框一致），高度仍保持 23px
        try:
            st.element_create("Nx.field", "from", "clam")
            st.layout("TEntry", [
                ("Nx.field", {"sticky": "nswe", "border": "1", "children": [
                    ("Entry.padding", {"sticky": "nswe", "children": [
                        ("Entry.textarea", {"sticky": "nswe"})]})]})])
        except tk.TclError:
            pass
        st.configure("TEntry", padding=(3, 1), fieldbackground="#ffffff",
                     foreground="#2b3440", insertcolor="#2b3440",
                     bordercolor=EDGE_LINE, lightcolor=EDGE_LINE, darkcolor=EDGE_LINE)
        st.map("TEntry",
               bordercolor=[("focus", EDGE_PINK)],
               lightcolor=[("focus", EDGE_PINK)],
               darkcolor=[("focus", EDGE_PINK)],
               fieldbackground=[("disabled", "#f2f3f5"), ("readonly", "#f7f8fa")],
               foreground=[("disabled", "#9aa3ad")])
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
        # 表格边框：同样的招，用 clam 的 field 画边框，聚焦时变粉（失焦是浅灰）
        try:
            st.element_create("NxTv.field", "from", "clam")
            st.layout("Treeview", [
                ("NxTv.field", {"sticky": "nswe", "border": "1", "children": [
                    ("Treeview.padding", {"sticky": "nswe", "children": [
                        ("Treeview.treearea", {"sticky": "nswe"})]})]})])
        except tk.TclError:
            pass
        for name in ("Treeview", "Grid.Treeview", "Expl.Treeview"):
            st.configure(name, bordercolor=EDGE_LINE, lightcolor=EDGE_LINE,
                         darkcolor=EDGE_LINE)
            st.map(name, background=[("selected", TAB_PINK)],
                   foreground=[("selected", "#ffffff")],
                   bordercolor=[("focus", EDGE_PINK)],
                   lightcolor=[("focus", EDGE_PINK)],
                   darkcolor=[("focus", EDGE_PINK)])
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
        self._hex_hit = None         # 上一次 HEX 搜索命中的地址（再点就是往后找）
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
        """窗口/任务栏图标：优先 img/app.ico（里面带了 16~256 各种尺寸，系统自己挑最合适的）。"""
        ico = resource_path(os.path.join("img", "app.ico"))
        png = resource_path(os.path.join("img", "app.png"))
        if os.path.exists(ico):
            try:
                root.iconbitmap(ico)
                root.iconbitmap(default=ico)    # 之后弹出的 Toplevel 也用它
                return
            except tk.TclError:
                pass
        if os.path.exists(png):                 # 没有 .ico 才退回 PNG
            try:
                img = tk.PhotoImage(file=png)
                side = min(img.width(), img.height())
                fac = max(1, int(round(side / 64.0)))
                if fac > 1:
                    img = img.subsample(fac, fac)
                self._icon_img = img            # 保存引用，不然会被回收
                root.iconphoto(True, img)
            except tk.TclError:
                pass

    def _setup_fonts(self, root):
        """tk 系控件默认走 Tk*Font，改成和界面一样的雅黑 9、代码用 Consolas 9。"""
        import tkinter.font as tkfont
        for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont",
                     "TkCaptionFont", "TkSmallCaptionFont", "TkTooltipFont"):
            try:
                tkfont.nametofont(name).configure(family="Microsoft YaHei UI", size=9)
            except tk.TclError:
                pass
        try:
            tkfont.nametofont("TkFixedFont").configure(family=MONO[0], size=MONO[1])
        except tk.TclError:
            pass

    # ---- 下拉列表（combobox 的 Popdown）配色：默认是系统灰边 + 蓝底选中
    def _style_popdown(self, cb):
        """把某个下拉框的弹出列表改成：白底、粉色细边、粉色选中。"""
        try:
            tk_ = self.root.tk
            pd = str(tk_.call("ttk::combobox::PopdownWindow", cb))
            lb = pd + ".f.l"
            if not tk_.call("winfo", "exists", lb):
                return
            tk_.call(lb, "configure",
                     "-background", "#ffffff",
                     "-foreground", "#2b3440",
                     "-selectbackground", TAB_PINK,
                     "-selectforeground", "#ffffff",
                     "-borderwidth", "0",
                     "-relief", "flat",
                     "-highlightthickness", "1",
                     "-highlightbackground", EDGE_PINK,
                     "-highlightcolor", EDGE_PINK,
                     "-activestyle", "none")
            tk_.call(lb, "configure", "-font", ("Microsoft YaHei UI", 9))
        except tk.TclError:
            pass

    def _style_combos(self, widget=None):
        """把一棵控件树里的下拉框全部准备好（会提前建出 popdown 再改色）。"""
        stack = [widget or self.root]
        while stack:
            w = stack.pop()
            try:
                kids = w.winfo_children()
            except tk.TclError:
                continue
            for ch in kids:
                if isinstance(ch, ttk.Combobox):
                    self._style_popdown(ch)
                stack.append(ch)

    def _combos_tick(self):
        """弹窗是后来才建的，隔一会儿扫一下新建的 Toplevel 里的下拉框。"""
        stack, new = [self.root], []
        while stack:
            w = stack.pop()
            try:
                kids = w.winfo_children()
            except tk.TclError:
                continue
            for ch in kids:
                if isinstance(ch, tk.Toplevel):
                    name = str(ch)
                    if name not in self._combo_tops:
                        self._combo_tops.add(name)
                        new.append(ch)
                stack.append(ch)
        for top in new:
            self._style_combos(top)
        if self._asm_app is not None:           # 连接变化时让「抓取」跟着亮 / 灰
            try:
                self._asm_app.set_grab_enabled(self.n is not None)
            except Exception:                   # noqa: BLE001
                pass
        self.root.after(1500, self._combos_tick)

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
        self.t_asm = ttk.Frame(self.pages, padding=8)
        self._build_search()
        self._build_mem()
        self._build_watch()
        self._build_ptr()
        self._build_cheats()
        self._build_about()
        self._build_xwatch()
        self._build_code()
        self._build_asm()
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
        # 下拉列表也上粉色（弹窗里的靠 _combos_tick 补）
        self._combo_tops = set()
        self.root.after(80, self._style_combos)
        self.root.after(1500, self._combos_tick)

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
        self.cond = ttk.Combobox(row2, values=CONDS, width=12, state="readonly")
        self.cond.set(C_EQ)
        self.cond.pack(side="left", padx=4)
        self.cond.bind("<<ComboboxSelected>>", lambda e: self.sync_cond())
        ttk.Label(row2, text="值").pack(side="left")
        self.is_hex = tk.BooleanVar(value=True)
        self.sval = tk.StringVar()
        self._spad = self._hexvar(self.sval, self._search_len, lambda: self.is_hex.get(),
                                  floatfn=lambda: self._is_float())
        self.value = ttk.Entry(row2, width=17, textvariable=self.sval)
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
        self.value2 = ttk.Entry(row2, width=17, textvariable=self.sval2,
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
        ttk.Button(pager, text="◀", width=2, command=self.page_prev).pack(side="left")
        ttk.Button(pager, text="▶", width=2, command=self.page_next).pack(side="left", padx=4)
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
        self.b_refresh = ttk.Button(pager, text="刷新", width=5, command=self.refresh_vals)
        self.b_refresh.pack(side="right", padx=(10, 0))
        self.jump_page = ttk.Entry(pager, width=10)
        self.jump_page.pack(side="right", padx=(8, 2))
        self.jump_page.bind("<Return>", lambda e: self.page_goto())
        self.jump_page.bind("<FocusOut>", lambda e: self._sync_page_box())
        Tip(self.jump_page, "跳转页数")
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
        self.watch_menu.add_command(label="复制表达式", command=self.watch_copy_expr)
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
                                borderwidth=0, highlightthickness=1,
                                highlightbackground=EDGE_LINE, highlightcolor=EDGE_PINK)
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
                              borderwidth=0, highlightthickness=1,
                              highlightbackground=EDGE_LINE, highlightcolor=EDGE_PINK)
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
                             borderwidth=0, highlightthickness=1,
                             highlightbackground=EDGE_LINE, highlightcolor=EDGE_PINK)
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
                         (self.t_asm, "ASM 更新"), (self.t_about, "关于")):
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
        if cur == str(self.t_asm):
            self.root.after_idle(self.asm_load)      # 切到 ASM 页直接就是更新器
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
    # ---- ASM 更新页（内嵌 Interactive ASM Cheats Updater）
    def _build_asm(self):
        f = self.t_asm
        self.asm_host = ttk.Frame(f)
        self.asm_host.pack(fill="both", expand=True)
        self._asm_app = None
        self._asm_loading = False
        self.asm_tip = ttk.Label(self.asm_host, text="正在加载 ASM 更新器…",
                                 foreground="#6b7684")
        self.asm_tip.pack(anchor="w")

    def asm_load(self):
        """进 ASM 页就把更新器建好（只建一次），不用再点按钮。"""
        if self._asm_app is not None or self._asm_loading:
            return
        self._asm_loading = True
        self.status.config(text="正在加载 ASM 更新器…")
        self.root.after(20, self._asm_build)

    def _asm_progress(self, total, label="Locating"):
        """更新器本来要弹个小进度窗，现在改到底部进度条上（只重画，不处理点击，避免重入）。"""
        app = self
        total = max(1, int(total or 1))
        prev = app.status.cget("text")

        class _Host(object):
            def update(self, cur):
                try:
                    cur = max(0, min(int(cur), total))
                    app.prog.configure(maximum=total, value=cur)
                    app.status.config(text="%s… %d%%" % (label, cur * 100 // total))
                    app.root.update_idletasks()
                except tk.TclError:
                    pass

            def destroy(self):
                try:
                    app.prog.configure(value=0)
                    app.status.config(text=prev)
                except tk.TclError:
                    pass

        return _Host()

    def _grab_main(self):
        """把当前连接（实机 / 模拟器）的 main 代码段读出来，当成新版本 main 给更新器。"""
        n = self.n
        if n is None:
            raise RuntimeError("没有连接设备")
        main = int(getattr(n, "main_addr", 0) or 0)
        if not main:
            raise RuntimeError("拿不到 main 基址")
        reg = None
        for r in self.regions:
            if r.addr <= main < r.end and (r.perm & 4):      # 可执行段 = .text
                reg = r
                break
        if reg is None:
            raise RuntimeError("找不到 main 的可执行段，先刷新一下内存映射")
        size = min(reg.end - main, 160 << 20)               # 再大就不是代码段了
        if size < 0x1000:
            raise RuntimeError("main 代码段长度异常")
        out = bytearray()
        old = self.status.cget("text")
        self.prog.configure(maximum=size, value=0)
        try:
            step = 1 << 20
            while len(out) < size:
                data, err = n.read(main + len(out), min(step, size - len(out)))
                if not data:
                    break
                out += data
                self.prog.configure(value=len(out))
                self.status.config(text="正在读取 main… %d%%（%d MB）"
                                        % (len(out) * 100 // size, len(out) >> 20))
                self.root.update_idletasks()
                if err:
                    break
        finally:
            self.prog.configure(value=0)
            self.status.config(text=old)
        if len(out) < 0x1000:
            raise RuntimeError("读不到 main 代码段")
        label = "%s main @0x%X" % ("模拟器" if n.is_emu else "实机", main)
        return label, _DeviceMain(out, self.bid or "", label)

    def _asm_build(self):
        try:
            src = asm_src_dir()
            if src not in sys.path:
                sys.path.insert(0, src)
            os.environ["NXSEARCH_KEYS"] = os.path.join(HERE, "keys.txt")
            import importlib, warnings
            warnings.filterwarnings("ignore", category=SyntaxWarning)   # 第三方源码里的旧式转义
            iface = importlib.import_module("utilities.interface")
            iface.THIN_SB = thin_sb      # 文本框的滚动条跟别的页面一样是细条
            # 更新器的进度窗改成走底部进度条
            for mod in ("utilities.bytes_process", "utilities.NszDecompressor"):
                try:
                    importlib.import_module(mod).PROGRESS_HOST = self._asm_progress
                except Exception:              # noqa: BLE001
                    pass
            gi = _AsmGlobal()
            iface.CAN_GRAB = lambda: self.n is not None
            iface.GRAB_MAIN = self._grab_main
            self._asm_app = iface.CodeUpdaterInterface(gi, parent=self.asm_host,
                                                      run_loop=False)
            self._asm_loading = False
            self.asm_tip.pack_forget()
            keys = "keys.txt 已就位" if os.path.isfile(os.path.join(HERE, "keys.txt")) \
                else "未放 keys.txt（只做 NSO 比对不需要，解包才要）"
            self.status.config(text="ASM 更新器已就绪；" + keys)
        except Exception as e:                  # noqa: BLE001
            import traceback
            traceback.print_exc()
            self._asm_loading = False
            self.asm_tip.config(text="× ASM 更新器加载失败：" + str(e).splitlines()[0],
                                foreground="#d81b5f")
            self.status.config(text="× ASM 更新器加载失败")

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

        logo = self._about_pic(resource_path(os.path.join("img", "app.png")), 170)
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
        link(row1, "zzpong", "https://github.com/zzpong").pack(side="left", padx=(12, 0))

        row2 = tk.Frame(f, bg=bg)
        row2.pack(anchor="w", pady=(6, 0))
        tk.Label(row2, text="开　　发　", font=("Microsoft YaHei UI", 10),
                 bg=bg).pack(side="left")
        link(row2, "露易娘 Ruimusume", "https://github.com/Ruimusume").pack(side="left")

    def _about_pic(self, path, want=170):
        """读图片并平滑缩到 want 左右（有 Pillow 走 LANCZOS，没有就退回 Tk 整数缩小）。"""
        if not os.path.exists(path):
            return None
        try:
            from PIL import Image, ImageTk
        except ImportError:
            Image = None
        if Image is not None:
            try:
                im = Image.open(path)
                im.load()
                w, h = im.size
                side = min(w, h)
                if side > want:
                    k = want / float(side)
                    im = im.resize((max(1, int(round(w * k))),
                                    max(1, int(round(h * k)))),
                                   Image.LANCZOS)
                return ImageTk.PhotoImage(im)
            except (OSError, ValueError):
                pass                       # 解不了就当没装，走下面的兜底
        try:
            img = tk.PhotoImage(file=path)
        except tk.TclError:
            return None
        side = min(img.width(), img.height())
        fac = max(1, int(round(side / float(want))))
        if fac > 1:
            img = img.subsample(fac, fac)
        return img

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
                                  undo=True, borderwidth=0, relief="flat",
                                  background="#ffffff",
                                  highlightthickness=1, highlightbackground=EDGE_LINE,
                                  highlightcolor=EDGE_PINK)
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
                                          heap_base_of(n))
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
                                    heap_base_of(self.n))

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
        heap = heap_base_of(n)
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
        heap = heap_base_of(n)
        if not (main or heap):
            return
        text = self.cheat_text.get("1.0", "end")

        def job():
            self._ensure_regions_fresh()      # 金手指解析也用最新段表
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
        xl = getattr(self.n, "_xlate", None)   # 逻辑堆地址也认（先换成 alias）
        if callable(xl):
            addr = xl(addr)
        m = getattr(self.n, "main_addr", 0)
        h0, h1 = self._heap_bounds()          # 模拟器上就是 alias 窗口
        if m and m <= addr:
            end = m
            for r in sorted(self.regions, key=lambda r: r.addr):
                if r.addr <= end < r.end:
                    end = max(end, r.end)
            if addr < end:
                return "main+%X" % (addr - m)
        if h0 and h0 <= addr < h1:
            return "heap+%X" % (addr - h0)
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
        tgt = self._ptr_rd(self.p_target, "地址", 16)
        xl = getattr(self.n, "_xlate", None)   # 填的是逻辑堆地址就换成 alias
        if callable(xl):
            tgt = xl(tgt)
        p = {"target": tgt,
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
        xl = getattr(self.n, "_xlate", None)   # 统一显示 alias 地址（和 Breeze 一致）
        if callable(xl):
            addr = xl(addr)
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
            self._ensure_regions_fresh(force=True)   # 抓指针前先按当前映射刷一遍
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
            self.status.config(text="这一项还没解析出地址，先点「刷新」")
            return
        s = addr_plain(it["addr"])
        self.copy_text(s)
        self.status.config(text="已复制 当前地址 " + s)

    def watch_copy_expr(self):
        """复制表达式列原文（表达式列本身就是地址时，也按原文复制）。"""
        it = self._watch_sel()
        if not it:
            return
        s = (it.get("expr") or "").strip()
        if not s:
            self.status.config(text="这一项没有表达式")
            return
        self.copy_text(s)
        self.status.config(text="已复制 表达式 " + s)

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
        r2 = ttk.Frame(left)
        r2.pack(fill="x", pady=(2, 8))
        self.ptr = ttk.Entry(r2, width=26)
        self.ptr.pack(side="left", fill="x", expand=True)
        self.ptr.bind("<Return>", lambda e: self.goto_ptr())
        ttk.Button(r2, text="跳转", width=5,
                   command=self.goto_ptr).pack(side="left", padx=(4, 0))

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
        self.wvalue = ttk.Entry(r4, width=13, textvariable=self.wval)
        self.wvalue.pack(side="left", padx=4, fill="x", expand=True)
        self.wvalue.bind("<FocusOut>", self._wpad)
        self.wvalue.bind("<Return>", self._wpad)
        self._wpad()
        ttk.Button(r4, text="写入", width=5, command=self.poke).pack(side="left")
        self.b_hex = ttk.Button(r4, text="查找HEX", width=8, command=self._mem_find_hex)
        self.b_hex.pack(side="left", padx=(4, 0))
        Tip(self.b_hex, "弹窗查找 HEX（?? 通配）：从当前地址往选定方向、在 ±范围内找下一处\n"
                        "快捷键 Ctrl+F")
        self.root.bind("<Control-f>", self._mem_find_hex)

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
                               borderwidth=0, relief="flat", background="#ffffff",
                               highlightthickness=1, highlightbackground=EDGE_LINE,
                               highlightcolor=EDGE_PINK)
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
        """连模拟器：像 emuhost 一样无限等待 GDB 端口 / 游戏就绪，直读优先。"""
        if self.n:
            return
        self._connect_cancel = False
        self.info.config(text="等待模拟器开启 GDB 端口 %d…" % GdbNx.GDB_PORT)
        self._lock_conn(True)

        def job():
            while not self._connect_cancel:
                n = None
                errs = []
                for make in (lambda: FastNx("127.0.0.1", GdbNx.GDB_PORT),
                             lambda: GdbNx("127.0.0.1", GdbNx.GDB_PORT)):
                    try:
                        n = make()
                        break
                    except NxError as e:
                        errs.append(str(e))
                if n is None:
                    msg = errs[0] if errs else ""
                    if "连不上模拟器" in msg:
                        msg = "等待模拟器开启 GDB 端口 %d…" % GdbNx.GDB_PORT
                    else:
                        msg = "等待模拟器…（%s）" % msg.splitlines()[0][:60]
                    self.q.put(("status", msg))
                    time.sleep(1.0)
                    continue
                try:                     # 上次异常退出可能把观察点 / 断点留在模拟器里
                    n.stale_watch = self.conf.get("watch_last")
                    n.stale_breaks = self.conf.get("breaks")
                except AttributeError:
                    pass
                self.n = n
                kind = getattr(n, "kind_name", "模拟器")
                self.q.put(("status", "[%s] 已连接，等待游戏加载…" % kind))
                try:
                    r = n.prepare(resume=True,
                                  note=lambda s: self.q.put(("status", s)))
                except Exception as e:      # noqa: BLE001
                    try:
                        n.close()
                    except Exception:       # noqa: BLE001
                        pass
                    if self.n is n:
                        self.n = None
                    if not self._connect_cancel:
                        self.q.put(("status",
                                    "等待模拟器 / 游戏加载…（%s）"
                                    % str(e).splitlines()[0][:70]))
                        time.sleep(1.0)
                    continue
                if self._connect_cancel or self.n is not n:
                    try:
                        n.close()
                    except Exception:       # noqa: BLE001
                        pass
                    return None
                return n, r
            return None

        def done(res):
            if not res:
                return
            n, r = res
            if self._connect_cancel:
                try:
                    n.close()
                except Exception:           # noqa: BLE001
                    pass
                return
            self.n = n
            self._attached(r)

        self.run(job, done, "等待模拟器开启 GDB 端口 %d…" % GdbNx.GDB_PORT,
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
            # 模拟器固定按 Breeze 的「全部可写」逻辑（search new 扫所有可写段），
            # 不给选范围：下拉和起止框都禁用。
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
                                 self.n.main_addr, heap_base_of(self.n)))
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
        elif emu and getattr(self.n, "main_addr", 0) \
                and not getattr(self, "_bid_busy", False):
            self.root.after(600, self._bid_scan)   # 模拟器扫描秒出，连上就补一次
        self._refresh_tab_state()      # Watch 页签：模拟器才能点
        self._memmap_btn_state()       # 刷新按钮：只有模拟器可点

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
        self._connect_cancel = True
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
        self._connect_cancel = True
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
        lo, hi = merge_main_span(self.regions, main)
        if hi == main:
            hi = min(main + 0x2000000, 0x8000000000)
        return main, hi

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
                self._regions_ts = time.time()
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

    def refresh_region_table(self):
        self.meminfo.delete(*self.meminfo.get_children())
        self._region_rows = []
        mlo, mhi = self.main_range()
        a0, a1 = self._alias_span()
        for r in sorted(self.regions, key=lambda x: x.addr):
            if not r.readable:
                continue
            i = len(self._region_rows)
            self._region_rows.append(r)
            typ = type_name(r.type)
            if a0 and a0 <= r.addr < a1:
                typ = "alias"
            elif mlo and mlo <= r.addr < mhi:
                typ = "Main"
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
                # 顺手把「这次到底扫了多少」说清楚：段数 + 总字节
                self.status.config(text="范围 %s：%d 段，共 %s"
                                        % (sc, len(ws),
                                           mb(sum(b - a for a, b in ws))))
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
            if cond == C_UNKNOWN and self.scope.get() not in allowed and not emu:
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
        if getattr(self, "_emu", False) and self.n:
            # 模拟器固定「全部可写」（Breeze 的 search new 语义）：所有可读可写段。
            # main 的代码/只读段不扫；heap、TLS/线程栈等所有 rw 段都扫。
            return merge_ranges(self._rw_ranges())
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
        return merge_ranges(self._rw_ranges())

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
        """首次搜索后范围不能再改；模拟器上则一直是灰的（固定全部可写）。"""
        frozen = bool(locked) or bool(getattr(self, "_emu", False))
        try:
            self.scope.config(state="disabled" if frozen else "readonly")
            self.lo.config(state="disabled" if frozen else "normal")
            self.hi.config(state="disabled" if frozen else "normal")
        except tk.TclError:
            pass

    def _with_pause(self, fn):
        """读内存期间先暂停游戏，读完自动恢复（读到的是同一时刻的内存）。

        模拟器也暂停：不暂停的话整轮搜索不是一致性快照，搜索期间变化的值会被
        抓进来，结果和当前值对不上。暂停期间 RPM 直读照常，只是游戏逻辑停住。
        """
        if not self.n:
            return fn()
        try:
            self.n.pause()
        except (NxError, AttributeError):
            pass
        try:
            return fn()
        finally:
            try:
                self.n.resume()
            except (NxError, AttributeError):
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
        self._sync_page_box()
        self.status.config(text="已重置，后台那一轮已中止")

    def _ensure_regions_fresh(self, force=False):
        """模拟器：用之前按当前映射现刷一次（emuhost 的用法，不猜「加载完」）。

        节流 0.8 秒：连续解析表达式/监视刷新时不会每次都发 mappings 命令。
        """
        if not self.n or not getattr(self, "_emu", False):
            return
        now = time.time()
        if not force and now - getattr(self, "_regions_ts", 0.0) < 0.8:
            return
        try:
            self.regions = self.n.all_regions(refresh=True)
            self._regions_ts = now
        except (NxError, OSError):
            pass
        finally:
            self._memmap_resume()

    def do_search(self):
        if not self.n:
            messagebox.showinfo("未连接", "先点连接")
            return
        self._ensure_regions_fresh()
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
            try:
                self.n.pause()          # 先冻结：整轮读到的是同一时刻的内存
            except (NxError, AttributeError):
                pass
            try:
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
                hits, raw = search(self.n, ws, size, value, cond, value2,
                                   align=align, progress=self.progress,
                                   stop=self._cancelled, fkind=fkind)
                return hits, raw, None
            finally:
                try:
                    self.n.resume()         # 结果出来了再放行游戏
                except (NxError, AttributeError):
                    pass

        def done(r):
            hits, raw, snap = r
            if hits is None:                 # 取消 / 读失败
                self._scan_state(False)
                self.status.config(text="已取消：快照没建起来，再点一次「首次搜索」")
                return
            if isinstance(hits, array) and len(hits) > 1:
                # 按地址升序（Breeze 的 search list 也是这个顺序）：main 的命中
                # 不会被几万条 alias/堆结果压到后面几页。
                order = sorted(range(len(hits)), key=hits.__getitem__)
                ordered = array("Q", (hits[i] for i in order))
                if len(raw) == len(hits) * size:
                    buf = bytearray(len(raw))
                    for j, i in enumerate(order):
                        buf[j * size:(j + 1) * size] = raw[i * size:(i + 1) * size]
                    raw = bytes(buf)
                hits = ordered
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
        self._sync_page_box()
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

    def _sync_page_box(self):
        """跳转框跟着当前页走；正在里面输入时不抢。"""
        box = getattr(self, "jump_page", None)
        if box is None:
            return
        try:
            if self.root.focus_get() is box:
                return
            box.delete(0, "end")
            if self.hits:
                box.insert(0, str(self.page_no + 1))
        except (tk.TclError, AttributeError):
            pass

    def page_goto(self):
        """跳到第 N 页（从 1 算）；填错/超范围就贴到最近的合法页。"""
        box = getattr(self, "jump_page", None)
        if box is None or not self.hits:
            return
        try:
            n = int(box.get().strip())
        except ValueError:
            self._sync_page_box()
            return
        total = self.page_count()
        self.page_no = min(max(0, n - 1), total - 1)
        self.show_hits(TYPES[self.vtype.get()])
        box.delete(0, "end")          # 超范围时立刻回填真实页码（焦点还在框里也要改）
        box.insert(0, str(self.page_no + 1))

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

    def _rw_ranges(self):
        """所有可读可写段（Breeze 的 writable regions）。"""
        return [(r.addr, r.end) for r in (self.regions or ())
                if r.readable and (r.perm & 3) == 3]

    def _alias_span(self):
        """eden 的 alias 窗口 [起, 止)：堆数据真正映射在这里（heap 地址读不到）。"""
        a0 = (getattr(self.n, "alias_addr", 0) if self.n else 0) or 0
        a1 = (getattr(self.n, "alias_end", 0) if self.n else 0) or 0
        return (a0, a1) if a0 and a1 > a0 else (0, 0)

    def _heap_windows(self):
        """堆的「可读窗口」—— 搜索用的范围。

        模拟器（eden）的实际情况：`monitor info` 报的 Heap 区间是逻辑地址，
        mappings 里根本没有；真正可读的是 Alias 窗口里的 Normal 段。
        所以按优先级取：
          1. Heap 区间 ∩ 可读写段
          2. Alias 区间 ∩ 可读写段      ← eden 的堆数据在这
          3. 映射表里标成堆类型（0x05）的可读写段
          4. 都没有时：连续的大块可读写段（≥ 64 MB）
          5. 再不行才退回「全部可读写」
        """
        hlo = (getattr(self.n, "heap_addr", 0) if self.n else 0) or 0
        hhi = (getattr(self.n, "heap_end", 0) if self.n else 0) or 0
        a0, a1 = self._alias_span()
        direct = _heap_is_direct(self.n) if self.n else False
        key = (id(self.regions), len(self.regions or ()), hlo, hhi, a0, a1, direct)
        if getattr(self, "_hw_key", None) == key:
            return self._hw_cache
        rw = self._rw_ranges()
        heap = []
        if a0 and a1 and not direct:
            # eden：堆数据在 alias 窗口里，逻辑堆是镜像，别重复扫
            heap += [(max(x, a0), min(y, a1)) for x, y in rw if y > a0 and x < a1]
            hlo = hhi = 0
        heap += [(max(a, hlo), min(b, hhi)) for a, b in rw
                 if hlo and hhi and b > hlo and a < hhi]
        if not heap:                 # 没拿到布局时才用映射表里的堆类型段兜底
            heap += [(r.addr, r.end) for r in (self.regions or [])
                     if r.type == 0x05 and r.readable and (r.perm & 3) == 3]
        if not heap:
            heap = [(r.addr, r.end) for r in (self.regions or [])
                    if r.readable and (r.perm & 3) == 3 and r.size >= (64 << 20)]
        if not heap:
            heap = rw
        wins = merge_ranges(heap)
        self._hw_cache, self._hw_key = wins, key
        return wins

    def _heap_bounds(self):
        """堆区间：模拟器上用 alias 窗口（那才是真实映射、指针值指向的地方）。"""
        a0, a1 = alias_heap_span(self.n)
        if a0:
            return a0, a1
        h0 = (getattr(self.n, "heap_addr", 0) if self.n else 0) or 0
        h1 = (getattr(self.n, "heap_end", 0) if self.n else 0) or 0
        if h0 and h1 > h0:
            return h0, h1
        ws = self._heap_windows()
        if not ws:
            return 0, 0
        return min(a for a, _ in ws), max(b for _, b in ws)

    def _heap_base(self):
        """heap+ 偏移的基准：模拟器是 alias 起点（Breeze 的 alias+ 同一个数），实机是堆头。"""
        lo, hi = self._heap_bounds()
        return lo if lo else 0

    def heap_first(self):
        """heap 区第一个地址（兼容老调用）：统一走 _heap_base()。"""
        return self._heap_base()

    def _mod_expr(self, addr):
        """地址 → heap+偏移 / main+偏移；两边都不在返回 None。

        eden 的命中地址落在 Alias 窗口里，heap+ 的偏移也按 alias 起点算，
        所以和 Breeze 的 alias+ 偏移完全一致。
        """
        if not self.n or not addr:
            return None
        a0, a1 = self._alias_span()
        if a0 and a0 <= addr < a1:
            return "alias+%X" % (addr - a0)
        h0, h1 = self._heap_bounds()          # 模拟器上就是 alias 窗口
        if h0 and h0 <= addr < h1:
            return "heap+%X" % (addr - h0)
        m0, m1 = self.main_range()
        if m0 and m0 <= addr < m1:
            return "main+%X" % (addr - m0)
        for r in (self.regions or ()):      # TLS / 内核栈：没有表达式，显示类型文本
            if r.addr <= addr < r.end and r.type in (0x0C, 0x13):
                return MTYPE.get(r.type, "-")
        return None

    def _heap_expr_of(self, addr):
        """结果表那一列：heap+… / main+… / TLS / 都不在返回 "-"。"""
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
        if expr in ("TLS", "内核栈"):
            self.status.config(text="%s 地址没有 heap+/main+ 表达式" % expr)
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
        self._ensure_regions_fresh()      # 表达式要用最新段表（无需手动刷映射）
        syms = {}
        if self.n:
            syms["main"] = getattr(self.n, "main_addr", 0) or 0
            syms["heap"] = heap_base_of(self.n)
            a0 = getattr(self.n, "alias_addr", 0) or 0
            if a0:
                syms["alias"] = a0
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

    # ---- HEX 搜索（内存页 / 弹窗内存查看共用）
    @staticmethod
    def _hex_len(raw):
        n = 0
        for tok in raw.replace(",", " ").split():
            if tok in ("??", "**", "?"):
                n += 1
            else:
                n += len(tok.replace("0x", "").replace("0X", "")) // 2
        return n

    def _hex_scan(self, rx, nbytes, cur, span, direction):
        """在 cur 附近找第一处，返回地址列表（0/1 个）。在后台线程里跑。"""
        n = self.n
        lo_d, hi_d = max(0, cur), cur + span
        lo_u, hi_u = max(0, cur - span), cur + nbytes

        def scan(lo, hi):
            out = []
            carry, carry_addr = b"", 0
            for a, data in iter_blocks(n, lo, hi, stop=self._cancelled):
                if self._cancelled():
                    break
                if carry and a == carry_addr + len(carry):      # 跨块衔接
                    buf, base = carry + data, carry_addr
                else:
                    buf, base = data, a
                m = rx.search(buf)
                if m is not None:
                    out.append(base + m.start())
                    break
                self.progress(max(0, a - lo), max(1, hi - lo))
                if nbytes > 1:
                    carry = buf[-(nbytes - 1):]
                    carry_addr = base + len(buf) - len(carry)
                else:
                    carry, carry_addr = b"", 0
            return out

        if direction == "向上":
            return scan(lo_u, hi_u)
        hits = scan(lo_d, hi_d)
        if not hits and direction == "双向":
            hits = scan(lo_u, min(lo_d, hi_u))
        return hits

    def _mem_find_hex(self, ev=None):
        """Ctrl+F：在内存页弹「查找 HEX」。"""
        if not self.n:
            self.status.config(text="先连接实机或模拟器")
            return "break"
        self.nb.select(self.t_mem)
        self.hex_finder(
            anchor_fn=lambda: int(self.sel if self.sel else self.cur),
            on_hit=self._hex_jump)
        return "break"

    def _hex_jump(self, addr, nbytes):
        self._hex_hit = addr
        self.goto_addr(addr, note="HEX 命中 0x%X（%d 字节）" % (addr, nbytes),
                       keep_sel=(addr, addr + nbytes - 1))

    def hex_finder(self, anchor_fn, on_hit, parent=None):
        """弹「查找 HEX」小窗：显示起始地址，回车查找、Esc 关闭，连点 = 继续往后找。"""
        if not self.n:
            self.status.config(text="先连接实机或模拟器")
            return
        base = parent or self.root
        win = tk.Toplevel(base)
        win.title("查找 HEX")
        try:
            win.transient(base)
        except tk.TclError:
            pass
        win.resizable(False, False)
        last = getattr(self, "_hex_last", None)
        if not isinstance(last, dict):
            last = self._hex_last = {"pat": "", "rng": "100000", "dir": "向下"}
        st = {"hit": None, "busy": False}

        f = ttk.Frame(win, padding=(10, 8))
        f.pack(fill="x")
        ttk.Label(f, text="字节").grid(row=0, column=0, sticky="w")
        pat = ttk.Entry(f, width=34)
        pat.grid(row=0, column=1, columnspan=4, sticky="we", padx=(6, 0))
        pat.insert(0, (last.get("pat") or "").upper())
        pat.select_range(0, "end")
        pat.focus_set()
        ttk.Label(f, text="±").grid(row=1, column=0, sticky="w", pady=(6, 0))
        rng = ttk.Entry(f, width=7)
        rng.grid(row=1, column=1, sticky="w", padx=(6, 0), pady=(6, 0))
        rng.insert(0, last.get("rng") or "100000")
        d = ttk.Combobox(f, values=("向下", "向上", "双向"), width=5, state="readonly")
        d.grid(row=1, column=2, sticky="w", padx=(8, 0), pady=(6, 0))
        d.set(last.get("dir") or "向下")
        go = ttk.Button(f, text="查找", width=6)
        go.grid(row=1, column=3, sticky="e", padx=(8, 0), pady=(6, 0))
        ttk.Button(f, text="关闭", width=6,
                   command=win.destroy).grid(row=1, column=4, sticky="e",
                                             padx=(4, 0), pady=(6, 0))
        from_lbl = ttk.Label(f, text="", foreground="#6b7684")
        from_lbl.grid(row=2, column=0, columnspan=5, sticky="w", pady=(6, 0))
        info = ttk.Label(win, text="", foreground="#6b7684", padding=(10, 0, 10, 8))

        def set_info(txt):
            info.config(text=txt)
            if txt and not info.winfo_manager():
                info.pack(anchor="w")

        def show_from():
            """把「从哪个地址开始搜」显示出来（跟着当前选中/光标走）。"""
            try:
                a = int(anchor_fn() or 0)
                from_lbl.config(text="从 0x%X 开始，%s，±0x%s"
                                     % (a, d.get() or "向下", rng.get().strip().upper() or "100000"))
            except (tk.TclError, ValueError):
                from_lbl.config(text="从 0x0 开始")

        def upcase():
            t = pat.get()
            u = t.upper()
            if u != t:
                pos = pat.index("insert")
                pat.delete(0, "end")
                pat.insert(0, u)
                pat.icursor(pos)

        def find():
            if st["busy"]:
                return
            upcase()
            raw = pat.get().strip()
            if not raw:
                set_info("先填要搜的字节")
                return
            try:
                span = int(rng.get().strip().replace(" ", ""), 16)
            except ValueError:
                span = 0x100000
            span = max(0x1000, min(span, 0x40000000))
            direction = d.get() or "向下"
            last.update(pat=raw, rng=rng.get().strip().upper(), dir=direction)
            cur = int(anchor_fn() or 0)
            if st["hit"] is not None and st["hit"] == cur:
                cur = cur - 1 if direction == "向上" else cur + 1
            nbytes = self._hex_len(raw)
            try:
                rx = self._aob_regex(raw)
            except ValueError as e:
                set_info("字节写法不对：%s" % e)
                return
            st["busy"] = True
            set_info("搜索中…（结束时自动跳过去）")
            show_from()
            self.stop = False
            self._prog_start = time.time()
            self.prog["value"] = 0

            def done(hits):
                st["busy"] = False
                if not win.winfo_exists():
                    return
                if not hits:
                    set_info("没找到（±0x%X%s）"
                             % (span, "，上下都试过了" if direction == "双向" else ""))
                    return
                hit = hits[0]
                st["hit"] = hit
                set_info("命中 0x%X（%d 字节）" % (hit, nbytes))
                on_hit(hit, nbytes)

            self.run(lambda: self._hex_scan(rx, nbytes, cur, span, direction), done,
                     "搜索 HEX…")

        go.config(command=find)
        win.bind("<Return>", lambda e: find())
        win.bind("<Escape>", lambda e: win.destroy())
        pat.bind("<KeyRelease>", lambda e: upcase(), add="+")
        pat.bind("<FocusOut>", lambda e: upcase(), add="+")
        for w in (rng, d):
            w.bind("<FocusOut>", lambda e: show_from(), add="+")
        win.bind("<FocusIn>", lambda e: show_from(), add="+")
        d.bind("<<ComboboxSelected>>", lambda e: show_from(), add="+")

        # 摆到父窗口正中（别缩在左上角）
        win.update_idletasks()
        w = win.winfo_reqwidth()
        h = win.winfo_reqheight()
        x = base.winfo_rootx() + max(0, (base.winfo_width() - w) // 2)
        y = base.winfo_rooty() + max(0, (base.winfo_height() - h) // 3)
        win.geometry("+%d+%d" % (max(0, x), max(0, y)))
        show_from()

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
              "flash": {}, "prev": None, "prev_addr": None, "last": 0.0}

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

        def find_hex():
            def hit(a, n):
                st["sel_a"], st["sel_b"] = a, a + n - 1
                go(absolute=a)
            self.hex_finder(
                anchor_fn=lambda: (st["sel_a"] if st["sel_a"] is not None
                                   else st["top"]),
                on_hit=hit, parent=win)

        win.bind("<Control-f>", lambda e: (find_hex(), "break")[1])
        ttk.Button(infobar, text="搜Hex", width=6,
                   command=find_hex).pack(side="right", padx=(0, 10))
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
            # 只有同一段地址（同一页）才比字节：换页后整页都不一样，不能全标绿
            if (st.get("prev_addr") == addr and st["prev"] is not None
                    and len(st["prev"]) == len(data)):
                now = time.time()
                prev, fl = st["prev"], st["flash"]
                for i, b in enumerate(data):
                    if prev[i] != b:
                        fl[addr + i] = now + FLASH_SEC
            st["prev"] = data
            st["prev_addr"] = addr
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

