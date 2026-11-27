# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['sweetspot.py'],
    pathex=[],
    binaries=[],
    datas=[('config.json', '.'), ('royal_R_3d_loop.gif', '.'), ('brand.mp4', '.')],
    hiddenimports=[],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['cv2'],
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
    name='Universal-Miner-Sweetspot',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['tiktok-app-icon.ico'],
)
