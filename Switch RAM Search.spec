# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置（版本资源直接写在这里，不再依赖 version_info.txt）。

打包：
    py -3 -m PyInstaller --noconfirm --clean "Switch RAM Search.spec"

改版本号要同步两处：
    1. NxSearch.pyw 的 APP_VER
    2. 这里的 APP_VER（同时决定 exe 文件名和资源管理器里看到的版本）

产物：dist\\Switch RAM Search v<APP_VER>.exe（单文件，含 img/ 资源）
"""
from PyInstaller.utils.hooks import collect_all
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable,
    VarFileInfo, VarStruct, VSVersionInfo)

APP_VER = "1.4.3"
NAME = "Switch RAM Search v%s" % APP_VER
VER_TUPLE = tuple(int(x) for x in APP_VER.split(".")) + (0,)

VERSION = VSVersionInfo(
    ffi=FixedFileInfo(
        filevers=VER_TUPLE,
        prodvers=VER_TUPLE,
        mask=0x3f,
        flags=0x0,
        OS=0x40004,
        fileType=0x1,
        subtype=0x0,
        date=(0, 0),
    ),
    kids=[
        StringFileInfo([
            StringTable("080404B0", [
                StringStruct("CompanyName", "露易娘 Ruimusume"),
                StringStruct("FileDescription", "Switch RAM Search (Noexes / Emu)"),
                StringStruct("FileVersion", APP_VER),
                StringStruct("InternalName", "NxSearch"),
                StringStruct("LegalCopyright", "Copyright (C) 2026 露易娘 Ruimusume"),
                StringStruct("OriginalFilename", "Switch RAM Search v%s.exe" % APP_VER),
                StringStruct("ProductName", "Switch RAM Search"),
                StringStruct("ProductVersion", APP_VER),
            ])
        ]),
        VarFileInfo([VarStruct("Translation", [2052, 1200])]),
    ],
)

datas = [("img", "img")]
binaries = []
hiddenimports = []
# 内嵌的 ASM 更新器是运行时才 import 的，PyInstaller 静态分析看不到，
# 所以这里把它的整条依赖链都显式收进来。
for pkg in ("capstone", "keystone", "cryptography", "Crypto",
            "zstandard", "nsz", "chardet",
            "enlighten", "blessed", "jinxed", "prefixed", "wcwidth",
            "PIL"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

# 内嵌工具用到的 tkinter 子模块（我们的代码本身没 import 这些）
hiddenimports += ["tkinter.scrolledtext", "tkinter.font", "tkinter.dialog"]

a = Analysis(
    ["NxSearch.pyw"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name=NAME,
    version=VERSION,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=["img/app.ico"],
)
