# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 打包配置。

打包：
    py -3 -m PyInstaller --noconfirm --clean "Switch RAM Search.spec"

改版本号要同步三处：
    1. NxSearch.pyw 的 APP_VER
    2. version_info.txt 里的 filevers / prodvers / FileVersion / ProductVersion
       / OriginalFilename
    3. 这里的 APP_VER（决定 exe 文件名）

产物：dist\\Switch RAM Search v<APP_VER>.exe（单文件，含 img/ 资源）
"""
from PyInstaller.utils.hooks import collect_all

APP_VER = "1.4.0"
NAME = "Switch RAM Search v%s" % APP_VER
VERSION_FILE = "version_info.txt"

datas = [("img", "img")]
binaries = []
hiddenimports = []
for pkg in ("capstone", "keystone"):
    d, b, h = collect_all(pkg)
    datas += d
    binaries += b
    hiddenimports += h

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
    version=VERSION_FILE,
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
