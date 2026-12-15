# Technical Spike #2: Early PySide6 Desktop Packaging & Bundle Strategy

**Status**: Completed (Stage 3 Block C Packaging Spike)  
**Scope**: Empirical dependency verification, native Qt bundle-size analysis, PyInstaller specification (`packaging/codex-desktop.spec`), automated smoke-test build runner (`packaging/build_desktop.py`), and cross-platform CI packaging pipeline (`.github/workflows/desktop-packaging.yml`).

---

## 1. Verified Dependency & Install Matrix

All Stage 3 desktop packaging targets **Python 3.12** as the primary frozen runtime while keeping workspace source compatibility at `requires-python >= 3.11`.

### 1.1 Empirically Verified Local Environment (Windows 10 x64)

Verified in the active `uv` workspace virtual environment (`uv sync --extra desktop`):

| Component | Verified Version | Notes |
| --- | --- | --- |
| Python | `3.12.12` (MSC v.1944 64-bit AMD64) | Official CPython 3.12 ABI; mature PySide6 & PyInstaller wheels |
| `PySide6` | `6.12.1` | Pulls `PySide6-Essentials 6.12.1`, `PySide6-Addons 6.12.1`, `shiboken6 6.12.1` |
| `qasync` | `0.28.0` | Bridges `asyncio` event loop onto Qt `QApplication` loop |
| `pydantic` | `2.14.4` | Shared protocol models (`codex-protocol`) |
| `aiosqlite` | `0.22.1` | Async SQLite thread index (`codex-core`) |

### 1.2 Why Python 3.12 + Optional `desktop` Extra

1. **Lean CLI / SDK Default**: Core CLI, App Server, and SDK users run `uv sync` or `pip install codex-cli` with **zero Qt dependencies**. Desktop dependencies live strictly behind the optional `desktop` extra (`uv sync --extra desktop`).
2. **Wheel & Hook Stability**: Python 3.12 has full prebuilt binary wheel coverage for `PySide6 6.12.1`, `shiboken6`, `pydantic-core`, and `PyInstaller` across Windows (`win_amd64`), macOS (`arm64`/`x86_64`), and Linux (`manylinux`), avoiding compilation regressions seen on bleeding-edge interpreters (e.g., 3.14).
3. **CI Matrix Coverage**: `.github/workflows/desktop-packaging.yml` builds and smoke-tests the bundle on `[ubuntu-latest, macos-latest, windows-latest]` under Python 3.12 (`uv python install 3.12`).

---

## 2. Bundle Size Strategy (Why Stage 3 Excludes `QtWebEngine`)

### 2.1 Empirical Unpacked Footprint of `PySide6 6.12.1`

Measured directly inside `.venv/Lib/site-packages/PySide6` on Windows x64:

| Subsystem / Artifact | Unpacked Size | Included in Stage 3 MVP? |
| --- | ---: | --- |
| `PySide6` full site-packages install | `646.2 MiB` | No (pruned by spec) |
| **`Qt6Core.dll` + `Qt6Gui.dll` + `Qt6Widgets.dll`** | **`25.55 MiB`** (`10.02 + 9.34 + 6.19`) | **Yes** |
| `Qt6WebEngineCore.dll` | `194.76 MiB` | **Excluded** |
| `QtWebEngineProcess.exe` | `0.76 MiB` | **Excluded** |
| `PySide6/resources/` (Chromium `.pak` + `icudtl.dat`) | `101.37 MiB` | **Excluded** |
| `PySide6/translations/qtwebengine_locales/` | `43.65 MiB` | **Excluded** |
| QML / QtQuick binaries & QML modules | `99.9 MiB` | **Excluded** |
| Qt3D binaries & modules | `28.7 MiB` | **Excluded** |
| QtMultimedia binaries & modules | `3.2 MiB` | **Excluded** |

**Key takeaway**: Omitting `QtWebEngine` (Chromium + ICU + PAK resources + locale packs) in the Stage 3 native `QtWidgets` MVP saves **~340–380+ MiB unpacked** (**~125+ MiB compressed**) immediately, and omitting `QML`/`Quick`/`Qt3D`/`QtMultimedia` trims another **~130 MiB unpacked**.

### 2.2 Enforcement in `packaging/codex-desktop.spec` & `packaging/build_desktop.py`

1. **Explicit Module Excludes**: `packaging/codex-desktop.spec` excludes `PySide6.QtWebEngineCore`, `PySide6.QtWebEngineWidgets`, `PySide6.QtWebEngineQuick`, `PySide6.Qt3DCore`, `PySide6.QtMultimedia`, `PySide6.QtQml`, `PySide6.QtQuick`, plus related add-on modules (`QtPdf`, `QtCharts`, `QtBluetooth`, `QtSensors`, etc.).
2. **Defense-in-Depth Asset Pruning**: `codex-desktop.spec` filters `a.binaries` and `a.datas` against forbidden WebEngine/QML/3D/Multimedia asset tokens in case a PyInstaller Qt hook pulls transitive libraries.
3. **Post-Build CI Guardrail**: `packaging/build_desktop.py` walks the built `dist/` bundle, prints a Markdown size breakdown (total unpacked MiB, file count, top 10 files), and exits with code `3` if **any** `QtWebEngine` binary leaks into the bundle.
4. **`onedir` Over `onefile`**: We target `onedir` (`COLLECT`, plus `BUNDLE` on macOS) instead of `onefile` because:
   - Instant cold startup (no ~70–120 MiB self-extraction into `%TEMP%` on every launch).
   - Required format for macOS `.app` bundles, Windows MSIX / InnoSetup installers, and Linux AppImage/Flatpak packaging.
   - Significantly lower false-positive antivirus flags on Windows.
5. **Future Stage 6 Optimization**: Switching `codex-desktop`'s dependency from meta-package `PySide6` to `PySide6-Essentials` (once confirmed no Addons widgets are needed) will shrink even developer `uv sync --extra desktop` installs by >350 MiB.

---

## 3. Platform Packaging & Distribution Notes

### 3.1 Windows (`codex-py-desktop.exe` / MSIX / Installer)

- **Output Layout**: `dist/codex-py-desktop/codex-py-desktop.exe` (windowed GUI subsystem `console=False`; set `CODEX_DESKTOP_CONSOLE=1` during local diagnostics if console stdout is needed).
- **Installer Formats**:
  - **MSIX** (preferred for enterprise & clean install/uninstall): wrap the `onedir` output with `makeappx.exe`, declare file/protocol associations, and cleanly integrate with Windows Start Menu and automatic updates.
  - **Inno Setup / WiX `.msi`** (fallback for environments restricting sideloaded MSIX): packages `dist/codex-py-desktop/` with standard per-user (`%LOCALAPPDATA%`) install without requiring elevation.
- **Code Signing**: Sign both `codex-py-desktop.exe`, bundled helper binaries (including `codex-win-sandbox.exe` in Stage 4), and the MSIX/installer with an Authenticode certificate (e.g., Azure Trusted Signing or EV code-signing cert via `signtool.exe` + RFC 3161 timestamp) to prevent Microsoft Defender SmartScreen blocks.
- **Headless Smoke Verification**: Running `codex-py-desktop.exe --smoke-exit` with `QT_QPA_PLATFORM=offscreen` validates frozen imports, Qt widget initialization, and clean exit (`0`) even on headless Windows CI runners.

### 3.2 macOS (`codex-py-desktop.app` / `.dmg`)

- **Output Layout**: `packaging/codex-desktop.spec` emits a native `BUNDLE` at `dist/codex-py-desktop.app` with `CFBundleIdentifier = dev.codexpy.desktop`, `NSHighResolutionCapable = True`, and `LSMinimumSystemVersion = 12.0`.
- **Disk Image (`.dmg`)**: Wrap `codex-py-desktop.app` using `hdiutil` or `create-dmg` for drag-to-Applications distribution.
- **Architecture Strategy**: Build dedicated `arm64` (Apple Silicon) and `x86_64` (Intel) bundles in release pipelines rather than shipping universal2 binaries unnecessarily, keeping download size smaller (note: PySide6 wheels on macOS are universal2 by default; `lipo -thin` can optionally slim single-arch release artifacts).
- **Code Signing & Notarization (Mandatory for Gatekeeper)**:
  1. Sign all embedded `.dylib`, `.so`, frameworks, and the main executable inside-out using `codesign --force --options runtime --timestamp --entitlements entitlements.plist --sign "Developer ID Application: ..."`.
  2. Include Hardened Runtime entitlements required by frozen CPython/Qt binaries (`com.apple.security.cs.allow-unsigned-executable-memory` and `com.apple.security.cs.disable-library-validation` if loading dynamic plugins, scoped as tightly as possible).
  3. Submit the `.dmg` or `.zip` via `xcrun notarytool submit --wait` and attach the ticket with `xcrun stapler staple`.

### 3.3 Linux (AppImage / Wayland / XCB / Headless CI)

- **Output Layout**: `dist/codex-py-desktop/codex-py-desktop` ELF binary + bundled shared libraries.
- **Distribution Formats**:
  - **AppImage** (`appimagetool` / `linuxdeploy`): single portable executable across distros; build on an older glibc baseline (e.g., Ubuntu 22.04 LTS / manylinux) for broad forward compatibility.
  - **Flatpak** (optional Stage 6): clean desktop integration and runtime isolation on immutable distros.
- **Display Backends (Wayland & X11/XCB)**:
  - PySide6 6.x ships both `wayland` and `xcb` QPA plugins. On minimal Linux installations, `xcb` requires `libxcb-cursor0`, `libxkbcommon0`, `libegl1`, `libgl1`, `libdbus-1-3`, and `libfontconfig1`.
  - Users running Wayland can override with `QT_QPA_PLATFORM=wayland` or fall back to `QT_QPA_PLATFORM=xcb` (XWayland).
- **Headless CI (`QT_QPA_PLATFORM=offscreen`)**:
  - Setting `QT_QPA_PLATFORM=offscreen` eliminates the need for `xvfb-run` in both pytest (`tests/unit/test_desktop_mvp.py`) and packaged smoke verification (`packaging/build_desktop.py --smoke-test`).
  - Only the minimal runtime shared libraries (`libegl1`, `libgl1`, `libxkbcommon0`, `libdbus-1-3`, `libfontconfig1`, `libglib2.0-0`, `libxcb-cursor0`) need to be present on `ubuntu-latest`.

---

## 4. Build & Smoke-Test Workflow

Local developer workflow:

```bash
# 1. Sync Python 3.12 desktop workspace + PyInstaller
uv sync --python 3.12 --extra desktop
uv pip install pyinstaller

# 2. Run headless offscreen desktop tests
uv run pytest tests/unit/test_desktop_mvp.py -v

# 3. Build bundle, enforce WebEngine exclusion, and verify --smoke-exit
uv run python packaging/build_desktop.py --smoke-test --size-report dist/bundle-size-summary.md
```

Automated CI workflow (`.github/workflows/desktop-packaging.yml`):
- Runs on `workflow_dispatch` and PRs modifying `packages/codex-desktop/**` or `packaging/**`.
- Executes on `ubuntu-latest`, `macos-latest`, and `windows-latest` with Python 3.12.
- Builds the `codex-cli` wheel (`uv build --package codex-cli`), runs headless Qt unit tests, builds `codex-py-desktop`, executes `--smoke-exit`, verifies zero leaked `QtWebEngine` files, and publishes a per-OS artifact size summary.

---

## 5. Honest Scope & Remaining Stage 6 Work

- **Verified in Stage 3**: Local Windows Python 3.12 + `PySide6 6.12.1` + `qasync 0.28.0` dependency matrix, unpacked PySide6 binary footprint breakdown, PyInstaller spec with strict WebEngine/QML/3D/Multimedia exclusion, cross-platform build/smoke script, and headless offscreen Qt test suite.
- **Deferred to Stage 6 (Release Hardening)**:
  - Automated code signing & notarization secrets (Windows Authenticode + Apple Developer ID / `notarytool`).
  - Native installer wrappers (MSIX / InnoSetup, signed `.dmg`, Linux AppImage).
  - Auto-update mechanism & crash reporting opt-in.
  - Evaluating `PySide6-Essentials` direct dependency vs full `PySide6` meta-package to cut dev install size.
