#!/usr/bin/env python3
"""KDE (kdialog) guided wizard for Install on Linux (install-on-linux) on Kubuntu.

Can be launched directly from Dolphin's right-click context menu or from a terminal.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import install_on_linux


def _kdialog(*args: str, title: str = "Install on Linux") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["kdialog", "--title", title, *args],
        capture_output=True,
        text=True,
        check=False,
    )


def pick_archive_gui() -> Optional[Path]:
    start_dir = str(Path.home() / "Downloads")
    if not Path(start_dir).is_dir():
        start_dir = str(Path.home())
    res = _kdialog(
        "--getopenfilename",
        start_dir,
        "Tar Archives (*.tar.gz *.tgz *.tar.xz *.tar.bz2 *.tar.zst *.tar);;All Files (*)",
    )
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return Path(res.stdout.strip())


def run_gui(archive_path: Optional[Path], preset_mode: Optional[str] = None) -> int:
    if shutil.which("kdialog") is None:
        print("kdialog not found. Use the CLI command 'install-on-linux' directly.", file=sys.stderr)
        return 1

    if archive_path is None:
        archive_path = pick_archive_gui()
        if archive_path is None:
            return 0

    if not archive_path.is_file():
        _kdialog("--error", f"Archive not found:\n{archive_path}")
        return 1

    env = install_on_linux.detect_environment()

    try:
        with tempfile.TemporaryDirectory(prefix="install-on-linux-gui-insp-") as tmp:
            extracted = Path(tmp) / "extracted"
            strip_dir = install_on_linux.safe_extract_archive(archive_path, extracted)
            analysis = install_on_linux.inspect_extracted_dir(archive_path, extracted, strip_dir)
            exec_rels = [str(p.relative_to(extracted)) for p in analysis.executables]
            icon_choices: list[tuple[str, str]] = []
            for idx, (ic_p, dims) in enumerate(analysis.icons[:10]):
                rel_ic = str(ic_p.relative_to(extracted))
                dim_s = f" ({dims[0]}x{dims[1]})" if dims else ""
                label = f"{rel_ic}{dim_s} (Recommended)" if idx == 0 else f"{rel_ic}{dim_s}"
                icon_choices.append((rel_ic, label))
            default_name = analysis.app_name
            version = analysis.version
            icon_rel = icon_choices[0][0] if icon_choices else "(none)"
    except Exception as exc:
        _kdialog("--error", f"Failed to inspect archive:\n{exc}")
        return 1

    mode_choice = preset_mode
    if not mode_choice:
        menu_items: list[str] = []
        if env.default_type == "deb":
            menu_items.extend([
                "deb-install",
                "Convert to .deb & Install (Default — Ubuntu/Debian supports .deb)",
                "deb-only",
                "Convert to .deb Package Only (save .deb next to archive)",
            ])
        menu_items.extend([
            "setup",
            "Quick Setup (User install + Start Menu + Desktop icon, no password)",
        ])

        supported_str = ", ".join(env.supported_types)
        res = _kdialog(
            "--menu",
            (
                f"Detected OS: {env.pretty_name} (family: {env.family}, native: {env.native_pkg_format})\n"
                f"Supported: {supported_str} | Default: {env.default_type}\n"
                f"Archive: {archive_path.name}\n"
                f"App: {default_name} (v{version}) | Icon: {icon_rel}\n\n"
                "Choose how to set up this application:"
            ),
            *menu_items,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return 0
        mode_choice = res.stdout.strip()

    name_res = _kdialog("--inputbox", "Application Name (shown in Start Menu & Desktop):", default_name)
    if name_res.returncode != 0:
        return 0
    chosen_name = name_res.stdout.strip() or default_name

    chosen_exec: Optional[str] = None
    if len(exec_rels) > 1:
        exec_args: list[str] = []
        for idx, rel in enumerate(exec_rels[:12]):
            label = f"{rel} (Recommended)" if idx == 0 else rel
            exec_args.extend([rel, label])
        ex_res = _kdialog("--menu", "Multiple executables found. Select the main program to launch:", *exec_args)
        if ex_res.returncode != 0:
            return 0
        chosen_exec = ex_res.stdout.strip() or exec_rels[0]
    elif exec_rels:
        chosen_exec = exec_rels[0]
    else:
        manual_ex = _kdialog("--inputbox", "No executable auto-detected. Enter relative path inside archive:", "")
        if manual_ex.returncode != 0 or not manual_ex.stdout.strip():
            return 0
        chosen_exec = manual_ex.stdout.strip()

    chosen_icon: Optional[str] = None
    if len(icon_choices) > 1:
        ic_args: list[str] = []
        for rel_ic, label in icon_choices:
            ic_args.extend([rel_ic, label])
        ic_args.extend(["__browse__", "Browse for another icon file on your computer..."])
        ic_res = _kdialog("--menu", "Multiple icons found inside archive. Select the app icon:", *ic_args)
        if ic_res.returncode != 0:
            return 0
        sel_ic = ic_res.stdout.strip()
        if sel_ic == "__browse__":
            ic_file = _kdialog(
                "--getopenfilename",
                str(archive_path.parent),
                "Icons (*.png *.svg *.ico *.xpm);;All Files (*)",
            )
            if ic_file.returncode == 0 and ic_file.stdout.strip():
                chosen_icon = ic_file.stdout.strip()
        elif sel_ic:
            chosen_icon = sel_ic
    elif icon_rel == "(none)":
        pick_ic = _kdialog(
            "--yesno",
            (
                f"No icon was found inside '{archive_path.name}'.\n\n"
                "Would you like to choose a .png or .svg icon file from your computer?\n"
                "(Select 'No' to auto-generate a clean badge icon.)"
            ),
        )
        if pick_ic.returncode == 0:
            ic_file = _kdialog(
                "--getopenfilename",
                str(archive_path.parent),
                "Icons (*.png *.svg *.ico *.xpm);;All Files (*)",
            )
            if ic_file.returncode == 0 and ic_file.stdout.strip():
                chosen_icon = ic_file.stdout.strip()

    create_desktop = True
    if mode_choice != "deb-only":
        desk_res = _kdialog("--yesno", f"Create a Desktop shortcut icon for '{chosen_name}'?")
        create_desktop = desk_res.returncode == 0

    try:
        if mode_choice == "deb-only":
            res = install_on_linux.run_install_or_convert(
                archive_path=archive_path,
                mode="deb",
                install_deb=False,
                output_deb=None,
                name_override=chosen_name,
                version_override=version,
                exec_override=chosen_exec,
                icon_override=chosen_icon,
                create_start_menu=True,
                create_desktop=False,
            )
            _kdialog(
                "--msgbox",
                f"Created .deb package successfully!\n\nPackage: {res['deb_path']}\nExecutable: {res['exec_rel']}\nIcon: {res['icon']}",
            )
        elif mode_choice == "deb-install":
            res = install_on_linux.run_install_or_convert(
                archive_path=archive_path,
                mode="deb",
                install_deb=True,
                output_deb=None,
                name_override=chosen_name,
                version_override=version,
                exec_override=chosen_exec,
                icon_override=chosen_icon,
                create_start_menu=True,
                create_desktop=create_desktop,
                use_pkexec=True,
            )
            _kdialog(
                "--msgbox",
                (
                    f"'{res['app_name']}' is now installed via .deb!\n\n"
                    f".deb file: {res['deb_path']}\n"
                    f"Start Menu: Added to Applications menu\n"
                    f"Desktop icon: {res['desktop_shortcut'] or '(skipped)'}"
                ),
            )
        else:
            res = install_on_linux.run_install_or_convert(
                archive_path=archive_path,
                mode="setup",
                install_deb=False,
                output_deb=None,
                name_override=chosen_name,
                version_override=version,
                exec_override=chosen_exec,
                icon_override=chosen_icon,
                create_start_menu=True,
                create_desktop=create_desktop,
            )
            _kdialog(
                "--msgbox",
                (
                    f"'{res['app_name']}' is ready!\n\n"
                    f"Installed to: {res['opt_dir']}\n"
                    f"Start Menu: {res['start_menu']}\n"
                    f"Desktop icon: {res['desktop_shortcut'] or '(skipped)'}"
                ),
            )
    except Exception as exc:
        _kdialog("--error", f"Operation failed:\n{exc}")
        return 1

    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="KDE GUI wizard for Install on Linux (install-on-linux)")
    parser.add_argument("archive", nargs="?", type=Path, help="Optional path to tarball.")
    parser.add_argument("--mode", choices=["setup", "deb-install", "deb-only"], help="Preset installation mode.")
    args = parser.parse_args(argv)
    return run_gui(args.archive, preset_mode=args.mode)


if __name__ == "__main__":
    raise SystemExit(main())
