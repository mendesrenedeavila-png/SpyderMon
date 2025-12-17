# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for SpyderMon
Build command: pyinstaller spydermon.spec
"""

import sys
from pathlib import Path

block_cipher = None

# Get the project root directory
project_root = Path(SPECPATH)

a = Analysis(
    [str(project_root / 'spydermon' / 'app.py')],
    pathex=[str(project_root)],
    binaries=[],
    datas=[],
    hiddenimports=[
        'PyQt6',
        'PyQt6.QtWidgets',
        'PyQt6.QtCore',
        'PyQt6.QtGui',
        'PyQt6.sip',
        'psutil',
        'loguru',
        'pefile',
        'pyqtgraph',
        'spydermon',
        'spydermon.app',
        'spydermon.core',
        'spydermon.core.process',
        'spydermon.gui',
        'spydermon.gui.main_window',
        'spydermon.gui.widgets',
        'spydermon.gui.styles',
        'spydermon.gui.styles.theme',
        'spydermon.utils',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter',
        'matplotlib',
        'numpy',
        'scipy',
        'pandas',
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='SpyderMon',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
