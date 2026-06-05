# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path


PROJECT_DIR = Path(SPECPATH)

a = Analysis(
    ["main.py"],
    pathex=[str(PROJECT_DIR), str(PROJECT_DIR / "src")],
    binaries=[],
    datas=[],
    hiddenimports=[
        "gerenciador_senhas_desktop",
        "gerenciador_senhas_desktop.app",
        "gerenciador_senhas_desktop.core",
        "gerenciador_senhas_desktop.aes_gcm",
        "pyodbc",
    ],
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
    name="Gerenciador de Senhas",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(PROJECT_DIR / "src" / "images" / "padlock.ico"),
)

