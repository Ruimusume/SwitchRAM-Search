# -*- coding: utf-8 -*-
"""验证 AOB→钩子这条链路（不连模拟器，用假后端）。"""
import importlib.util
import struct
import sys
import types

spec = importlib.util.spec_from_file_location(
    "nxsearch_probe", r"C:\Users\Ruimusume\Desktop\BreezePC\NxSearch.pyw")
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)

# 1) AOB 正则
rx = M.App._aob_regex("00 00 80 D2")
data = b"\x11\x22\x33\x44" + b"\x00\x00\x80\xD2" + b"\x00\x00\x80\xD3"
hits = [m.start() for m in rx.finditer(data)]
assert hits == [4], hits
rx2 = M.App._aob_regex("48 8B ?? 05")
assert rx2.pattern == b"H\x8b.\x05", rx2.pattern
print("AOB 正则 ok  命中偏移", hits)

# 2) 钩子模板带 AOB 注释
main, cave = 0x8089A000, 0x81000000
plan = M.HookPlan(main, 0x1D4038, 0xD2800000, cave, cave + 0x100, "mov x0, #0")
plain = plan.template(True).splitlines()
plan.note = "00 00 80 D2"
noted = plan.template(True).splitlines()
assert noted[0] == "// 来自 AOB  00 00 80 D2", noted[0]
assert noted[1:] == plain, "加注释不能动其它行"
assert plan.template(False).splitlines()[0].startswith("// 来自 AOB")
enc, code = plan.assemble(plan.template(True))
print("模板 ok  精简 cave %d 字节, 首行=%s" % (len(code), noted[0]))

# 3) aob_hook 对齐 + 传 note
class FakeApp(object):
    def __init__(self):
        self.status = types.SimpleNamespace(config=lambda **kw: None)
        self.got = None

    def hook_dialog(self, addr, note=""):
        self.got = (addr, note)


fake = FakeApp()
M.App.aob_hook(fake, 0x8089A000 + 0x1D403B, "48 8B ?? 05")
assert fake.got == (0x8089A000 + 0x1D4038, "48 8B ?? 05"), fake.got
fake2 = FakeApp()
M.App.aob_hook(fake2, 0x8089A000 + 0x1D4038, "")
assert fake2.got == (0x8089A000 + 0x1D4038, ""), fake2.got
print("对齐 ok  不对齐命中 →", hex(fake.got[0]), "note=", repr(fake.got[1]))

# 4) _scan_aob 取「对齐后的指令字」
class FakeNx(object):
    main_addr = 0x8089A000

    def __init__(self, blob):
        self.blob = blob

    def read(self, addr, n):
        off = addr - 0x8089A000
        if off < 0 or off >= len(self.blob):
            return None, "bad"
        return self.blob[off:off + n], None


blob = bytearray(0x1000)
struct.pack_into("<I", blob, 0x100, 0xD2800000)      # mov x0, #0
struct.pack_into("<I", blob, 0x200, 0x910003FD)      # mov x29, sp
n = FakeNx(bytes(blob))
fake3 = types.SimpleNamespace(n=n, regions=[types.SimpleNamespace(
    addr=0x8089A000, end=0x8089A000 + 0x1000, perm=5)])
rows = M.App._scan_aob(fake3, M.App._aob_regex("00 00 80 D2"))
assert len(rows) == 1, rows
at, word = rows[0]
assert at == 0x8089A000 + 0x100 and word == 0xD2800000, (hex(at), word)
print("扫描 ok  命中 M+%X  指令 %08X  %s"
      % (at - n.main_addr, word, M.disasm_one(struct.pack("<I", word), at)))

# 5) 不对齐命中也取到所在指令
blob2 = bytes(blob).replace(b"\x00\x00\x80\xD2", b"\xff\x00\x00\x80", 1)
n2 = FakeNx(blob2)
fake4 = types.SimpleNamespace(n=n2, regions=fake3.regions)
rows = M.App._scan_aob(fake4, M.App._aob_regex("00 00 80"))
at, word = rows[0]
assert at & 3 and (at & ~3) == 0x8089A000 + 0x100, hex(at)
assert word == struct.unpack("<I", blob2[0x100:0x104])[0], hex(word)
print("不对齐 ok  M+%X → 钩子在 M+%X，指令 %08X"
      % (at - n2.main_addr, (at & ~3) - n2.main_addr, word))
print("\n全部通过")
