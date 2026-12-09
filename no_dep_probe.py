# -*- coding: utf-8 -*-
"""no_dep_probe.py —— 假装没装 capstone / keystone，看程序能不能照跑"""

import importlib.machinery
import os
import sys

sys.modules["capstone"] = None          # 让 import capstone 直接失败
sys.modules["keystone"] = None

HERE = os.path.dirname(os.path.abspath(__file__))
nx = importlib.machinery.SourceFileLoader(
    "nxsearch", os.path.join(HERE, "NxSearch.pyw")).load_module()

print("capstone =", nx.capstone, " keystone =", nx.keystone)
print("disasm_one 回退 →", repr(nx.disasm_one(b"\x00\x00\x80\xD2", 0)))
try:
    nx._ks()
    print("× 没报错（不该）")
except nx.NxError as e:
    print("_ks() → NxError:", e)
print("模块完整导入 ok（App 类存在：%s）" % hasattr(nx, "App"))
