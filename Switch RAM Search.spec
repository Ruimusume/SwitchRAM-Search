# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置（版本资源直接写在这里，不再依赖 version_info.txt）。

打包：
    py -3 -m PyInstaller --noconfirm --clean "Switch RAM Search.spec"

改版本号要同步两处：
    1. NxSearch.pyw 的 APP_VER
    2. 这里的 APP_VER（同时决定 exe 文件名和资源管理器里看到的版本）

产物：dist\\Switch RAM Search v<APP_VER>.exe（单文件，含 img/ 资源）
"""
from PyInstaller.utils.hooks import (collect_all, collect_dynamic_libs,
                                     collect_submodules)
from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable,
    VarFileInfo, VarStruct, VSVersionInfo)

APP_VER = "1.5.0"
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
for pkg in ("capstone", "keystone", "cryptography", "zstandard", "chardet",
            "enlighten", "blessed", "jinxed", "prefixed", "wcwidth"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

# Pillow 只用于关于页读 PNG：只要 Image / ImageTk / PNG 插件，
# 不再 collect_all（AVIF 等插件占 4 MB+）。
hiddenimports += ["PIL.Image", "PIL.ImageTk", "PIL.PngImagePlugin"]

# pycryptodome 只给 ASM 的 AES / Counter 用，不收集 SelfTest / PublicKey 等
hiddenimports += collect_submodules("Crypto.Cipher")
hiddenimports += collect_submodules("Crypto.Util")
binaries += collect_dynamic_libs("Crypto")

# nsz 只给 ASM 的 NSO/NSZ 解压用：代码模块要，GUI 图片/字体不要
hiddenimports += collect_submodules(
    "nsz", filter=lambda n: not n.startswith("nsz.gui"))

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
# —— 再收一道：只留实际用到的二进制扩展
# Pillow 只打开 PNG，AVIF/WebP 解码器不用（_avif 压缩后 4 MB+）；
# pycryptodome 只给 ASM 的 AES / Counter 用，Hash/Math/PublicKey 等全不要。
KEEP_CRYPTO = (
    "Crypto\\Cipher\\_raw_aes", "Crypto\\Cipher\\_raw_aesni",
    "Crypto\\Cipher\\_raw_cbc", "Crypto\\Cipher\\_raw_cfb",
    "Crypto\\Cipher\\_raw_ctr", "Crypto\\Cipher\\_raw_ecb",
    "Crypto\\Cipher\\_raw_ofb", "Crypto\\Cipher\\_raw_xts",
    "Crypto\\Util\\_base64", "Crypto\\Util\\_cpuid_c",
    "Crypto\\Util\\_strxor",
)

def _keep_binary(name):
    if name.startswith(("PIL\\_avif", "PIL\\_webp")):
        return False
    if name.startswith("Crypto\\") and name.endswith(".pyd"):
        return name.startswith(KEEP_CRYPTO)
    return True

a.binaries = [b for b in a.binaries if _keep_binary(b[0])]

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
