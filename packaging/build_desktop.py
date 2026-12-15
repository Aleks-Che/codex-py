"""Cross-platform build and smoke-verification runner for codex-py-desktop."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "codex-py-desktop"
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SPEC = REPO_ROOT / "packaging" / "codex-desktop.spec"
DEFAULT_DIST_DIR = REPO_ROOT / "dist"
DEFAULT_WORK_DIR = REPO_ROOT / "build" / "pyinstaller"

_FORBIDDEN_BUNDLE_TOKENS = (
    "qtwebengine",
    "qt6webengine",
    "webenginecore",
    "webengineprocess",
)


@dataclass(frozen=True, slots=True)
class BundleMetrics:
    """Measured footprint of a built desktop bundle."""

    artifact_root: Path
    executable_path: Path
    file_count: int
    total_bytes: int
    largest_files: tuple[tuple[str, int], ...]
    forbidden_matches: tuple[str, ...]

    @property
    def total_mib(self) -> float:
        return self.total_bytes / (1024 * 1024)


def resolve_pyinstaller_command(
    spec_path: Path,
    *,
    dist_dir: Path,
    work_dir: Path,
    clean: bool = True,
) -> list[str]:
    """Build the PyInstaller invocation targeting the active Python environment."""
    cmd: list[str] = [sys.executable, "-m", "PyInstaller", "--noconfirm"]
    if clean:
        cmd.append("--clean")
    cmd.extend(
        [
            "--distpath",
            str(dist_dir),
            "--workpath",
            str(work_dir),
            str(spec_path),
        ]
    )
    return cmd


def locate_built_artifact(
    dist_dir: Path,
    *,
    app_name: str = APP_NAME,
    target_platform: str | None = None,
) -> tuple[Path, Path]:
    """Return ``(artifact_root, executable_path)`` for the built desktop bundle."""
    plat = target_platform or sys.platform
    if plat == "darwin":
        app_bundle = dist_dir / f"{app_name}.app"
        app_exe = app_bundle / "Contents" / "MacOS" / app_name
        if app_exe.is_file():
            return app_bundle, app_exe
        onedir_root = dist_dir / app_name
        onedir_exe = onedir_root / app_name
        return onedir_root, onedir_exe

    onedir_root = dist_dir / app_name
    exe_name = f"{app_name}.exe" if plat == "win32" else app_name
    return onedir_root, onedir_root / exe_name


def collect_bundle_metrics(
    artifact_root: Path,
    executable_path: Path,
    *,
    top_n: int = 10,
) -> BundleMetrics:
    """Walk the built bundle to compute unpacked size and verify exclusions."""
    files: list[tuple[str, int]] = []
    forbidden: list[str] = []
    total_bytes = 0

    for path in artifact_root.rglob("*"):
        if not path.is_file():
            continue
        size = path.stat().st_size
        rel = path.relative_to(artifact_root).as_posix()
        files.append((rel, size))
        total_bytes += size
        lowered = rel.lower()
        if any(token in lowered for token in _FORBIDDEN_BUNDLE_TOKENS):
            forbidden.append(rel)

    files.sort(key=lambda item: item[1], reverse=True)
    return BundleMetrics(
        artifact_root=artifact_root,
        executable_path=executable_path,
        file_count=len(files),
        total_bytes=total_bytes,
        largest_files=tuple(files[:top_n]),
        forbidden_matches=tuple(sorted(forbidden)),
    )


def format_metrics_markdown(metrics: BundleMetrics) -> str:
    """Render a concise Markdown summary suitable for stdout or GitHub Step Summary."""
    lines = [
        f"### Desktop Bundle Summary (`{platform.system()} {platform.machine()}`)",
        "",
        f"- **Artifact root**: `{metrics.artifact_root}`",
        f"- **Executable**: `{metrics.executable_path}`",
        f"- **File count**: `{metrics.file_count}`",
        f"- **Unpacked size**: `{metrics.total_mib:.2f} MiB` (`{metrics.total_bytes:,}` bytes)",
        f"- **Excluded WebEngine artifacts found**: `{len(metrics.forbidden_matches)}`",
        "",
        "| Top Bundle Files | Size (MiB) |",
        "| --- | ---: |",
    ]
    for rel, size in metrics.largest_files:
        lines.append(f"| `{rel}` | {size / (1024 * 1024):.2f} |")
    return "\n".join(lines) + "\n"


def run_pyinstaller(
    spec_path: Path,
    *,
    dist_dir: Path,
    work_dir: Path,
    clean: bool = True,
) -> int:
    """Invoke PyInstaller to produce the desktop bundle."""
    if not spec_path.is_file():
        print(f"ERROR: PyInstaller spec not found: {spec_path}", file=sys.stderr)
        return 2

    pyinstaller_bin = shutil.which("pyinstaller")
    cmd = resolve_pyinstaller_command(
        spec_path,
        dist_dir=dist_dir,
        work_dir=work_dir,
        clean=clean,
    )
    print(f"Building desktop bundle with: {' '.join(cmd)}")
    if pyinstaller_bin:
        print(f"(Detected pyinstaller CLI on PATH: {pyinstaller_bin})")

    result = subprocess.run(cmd, cwd=str(REPO_ROOT), check=False)
    return result.returncode


def run_smoke_test(
    executable_path: Path,
    *,
    timeout_seconds: float = 30.0,
    force_offscreen: bool = True,
) -> int:
    """Launch the packaged binary with ``--smoke-exit`` to verify startup."""
    if not executable_path.is_file():
        print(f"ERROR: Packaged executable not found: {executable_path}", file=sys.stderr)
        return 2

    env = os.environ.copy()
    if force_offscreen or sys.platform.startswith("linux"):
        env.setdefault("QT_QPA_PLATFORM", "offscreen")

    cmd = [str(executable_path), "--smoke-exit"]
    print(
        f"Running packaged smoke test: {' '.join(cmd)} "
        f"(QT_QPA_PLATFORM={env.get('QT_QPA_PLATFORM', '<default>')})"
    )
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(executable_path.parent),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(
            f"ERROR: Packaged executable timed out after {timeout_seconds:.1f}s.",
            file=sys.stderr,
        )
        return 124

    if completed.stdout.strip():
        print(completed.stdout.strip())
    if completed.stderr.strip():
        print(completed.stderr.strip(), file=sys.stderr)

    if completed.returncode != 0:
        print(
            f"ERROR: Packaged smoke test exited with code {completed.returncode}.",
            file=sys.stderr,
        )
        return completed.returncode

    print("Packaged smoke test passed (--smoke-exit returned 0).")
    return 0


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build and optionally smoke-test the codex-py-desktop PyInstaller bundle.",
    )
    parser.add_argument(
        "--spec",
        type=Path,
        default=DEFAULT_SPEC,
        help="Path to the PyInstaller .spec file (default: packaging/codex-desktop.spec).",
    )
    parser.add_argument(
        "--dist-dir",
        type=Path,
        default=DEFAULT_DIST_DIR,
        help="Output directory for built bundles (default: dist).",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=DEFAULT_WORK_DIR,
        help="Temporary PyInstaller build directory (default: build/pyinstaller).",
    )
    parser.add_argument(
        "--skip-clean",
        action="store_true",
        help="Skip PyInstaller --clean flag for faster incremental local builds.",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Run the packaged executable with --smoke-exit after building.",
    )
    parser.add_argument(
        "--smoke-only",
        action="store_true",
        help="Skip building and run metrics + --smoke-exit against an existing bundle.",
    )
    parser.add_argument(
        "--smoke-timeout",
        type=float,
        default=30.0,
        help="Timeout in seconds for --smoke-exit verification (default: 30).",
    )
    parser.add_argument(
        "--size-report",
        type=Path,
        default=None,
        help="Optional path to write a Markdown bundle-size summary.",
    )
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    spec_path = args.spec.resolve()
    dist_dir = args.dist_dir.resolve()
    work_dir = args.work_dir.resolve()

    if not args.smoke_only:
        rc = run_pyinstaller(
            spec_path,
            dist_dir=dist_dir,
            work_dir=work_dir,
            clean=not args.skip_clean,
        )
        if rc != 0:
            return rc

    artifact_root, executable_path = locate_built_artifact(dist_dir)
    if not artifact_root.exists():
        print(f"ERROR: Built artifact directory missing: {artifact_root}", file=sys.stderr)
        return 2

    metrics = collect_bundle_metrics(artifact_root, executable_path)
    markdown = format_metrics_markdown(metrics)
    print(markdown)

    if args.size_report is not None:
        report_path = args.size_report.resolve()
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(markdown, encoding="utf-8")

    if metrics.forbidden_matches:
        print(
            "ERROR: Excluded QtWebEngine artifacts leaked into bundle:\n"
            + "\n".join(f"  - {item}" for item in metrics.forbidden_matches),
            file=sys.stderr,
        )
        return 3

    if args.smoke_test or args.smoke_only:
        return run_smoke_test(
            executable_path,
            timeout_seconds=args.smoke_timeout,
            force_offscreen=True,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
