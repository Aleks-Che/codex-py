# -*- mode: python ; coding: utf-8 -*-
"""Cross-platform PyInstaller spec for codex-py-desktop (Stage 3 Native Qt MVP).

Intentionally excludes heavy unused Qt subsystems (QtWebEngine, QML/Quick, Qt3D,
QtMultimedia, etc.) so the native QtWidgets MVP bundle stays lean (~125+ MiB
compressed / ~350+ MiB unpacked saved by omitting Chromium/QtWebEngine).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

# SPECPATH is injected by PyInstaller and points to the directory containing this spec.
SPEC_DIR = Path(SPECPATH).resolve()  # type: ignore[name-defined]  # noqa: F821
REPO_ROOT = SPEC_DIR.parent
ENTRYPOINT = REPO_ROOT / "packages" / "codex-desktop" / "src" / "codex_desktop" / "main.py"

PACKAGE_SRC_DIRS = [
    str(REPO_ROOT / "packages" / "codex-protocol" / "src"),
    str(REPO_ROOT / "packages" / "codex-core" / "src"),
    str(REPO_ROOT / "packages" / "codex-server" / "src"),
    str(REPO_ROOT / "packages" / "codex-sdk" / "src"),
    str(REPO_ROOT / "packages" / "codex-desktop" / "src"),
]

# Required Stage 3 excludes plus closely related unused Qt modules.
EXCLUDED_MODULES = [
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebEngineQuick",
    "PySide6.QtWebChannel",
    "PySide6.QtWebSockets",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.Qt3DInput",
    "PySide6.Qt3DLogic",
    "PySide6.Qt3DExtras",
    "PySide6.Qt3DAnimation",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.QtSpatialAudio",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtQuickControls2",
    "PySide6.QtQuick3D",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtCharts",
    "PySide6.QtDataVisualization",
    "PySide6.QtGraphs",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtBluetooth",
    "PySide6.QtNfc",
    "PySide6.QtPositioning",
    "PySide6.QtLocation",
    "PySide6.QtSensors",
    "PySide6.QtSerialPort",
    "PySide6.QtRemoteObjects",
    "PySide6.QtScxml",
    "PySide6.QtStateMachine",
    "PySide6.QtTextToSpeech",
    "PySide6.QtVirtualKeyboard",
    "PySide6.QtTest",
    "PySide6.QtSql",
    "tkinter",
    "pytest",
]

# Explicit hidden imports for first-party workspace packages and runtime deps.
HIDDEN_IMPORTS = sorted(
    set(
        [
            "codex_protocol",
            "codex_core",
            "codex_server",
            "codex_sdk",
            "codex_desktop",
            "qasync",
            "aiosqlite",
            "pydantic",
            "pydantic_core",
            "sqlite3",
            "httpx",
            "websockets",
            *collect_submodules("codex_protocol"),
            *collect_submodules("codex_core"),
            *collect_submodules("codex_server"),
            *collect_submodules("codex_sdk"),
            *collect_submodules("codex_desktop"),
        ]
    )
)

# Defense-in-depth substrings to prune if a transitive Qt hook attempts to pull heavy binaries/data.
_FORBIDDEN_ASSET_TOKENS = (
    "qtwebengine",
    "qt6webengine",
    "webenginecore",
    "webenginewidgets",
    "webenginequick",
    "qtwebengineprocess",
    "icudtl.dat",
    "qt6qml",
    "qt6quick",
    "qt63d",
    "qt6multimedia",
    "qt6pdf",
)


def _is_forbidden_asset(toc_entry: tuple[str, ...]) -> bool:
    dest = toc_entry[0].replace("\\", "/").lower()
    src = toc_entry[1].replace("\\", "/").lower() if len(toc_entry) > 1 else ""
    return any(token in dest or token in src for token in _FORBIDDEN_ASSET_TOKENS)


a = Analysis(  # type: ignore[name-defined]  # noqa: F821
    [str(ENTRYPOINT)],
    pathex=PACKAGE_SRC_DIRS,
    binaries=[],
    datas=[],
    hiddenimports=HIDDEN_IMPORTS,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES,
    noarchive=False,
    optimize=0,
)

# Strip any excluded heavy Qt binaries/resources that might slip in via transitive plugins.
a.binaries = [entry for entry in a.binaries if not _is_forbidden_asset(entry)]
a.datas = [entry for entry in a.datas if not _is_forbidden_asset(entry)]

pyz = PYZ(a.pure)  # type: ignore[name-defined]  # noqa: F821

# Allow opting into console mode for local diagnostics while defaulting to windowed GUI.
_use_console = os.environ.get("CODEX_DESKTOP_CONSOLE", "0") == "1"

exe = EXE(  # type: ignore[name-defined]  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="codex-py-desktop",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=_use_console,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(  # type: ignore[name-defined]  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="codex-py-desktop",
)

if sys.platform == "darwin":
    app = BUNDLE(  # type: ignore[name-defined]  # noqa: F821
        coll,
        name="codex-py-desktop.app",
        icon=None,
        bundle_identifier="dev.codexpy.desktop",
        info_plist={
            "CFBundleDisplayName": "Codex Desktop",
            "CFBundleName": "codex-py-desktop",
            "CFBundleShortVersionString": "0.1.0",
            "CFBundleVersion": "0.1.0",
            "NSHighResolutionCapable": True,
            "LSMinimumSystemVersion": "12.0",
        },
    )
