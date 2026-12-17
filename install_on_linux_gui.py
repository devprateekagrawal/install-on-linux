#!/usr/bin/env python3
"""KDE guided wizard for Install on Linux (install-on-linux) on Kubuntu.

Uses kdialog for quick prompts and a PyQt6 icon-picker dialog with a live
preview sidebar so users can see the exact icon they are selecting.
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


def _format_bytes(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes} B"


def build_qt_icon_picker_dialog(
    extracted_dir: Path,
    icons: list[tuple[Path, Optional[tuple[int, int]]]],
    browse_start_dir: Path,
):
    """Build a PyQt6 icon picker QDialog with a live image preview sidebar."""
    from PyQt6 import QtCore, QtGui, QtWidgets

    class IconPickerDialog(QtWidgets.QDialog):
        def __init__(self) -> None:
            super().__init__()
            self.setWindowTitle("Install on Linux — Select App Icon")
            self.resize(820, 480)
            self.setMinimumSize(680, 400)
            self.selected_value: Optional[str] = None

            root_layout = QtWidgets.QVBoxLayout(self)
            root_layout.setSpacing(10)

            header = QtWidgets.QLabel(
                "Select the icon to use in the Start Menu and Desktop shortcut:"
            )
            root_layout.addWidget(header)

            body_layout = QtWidgets.QHBoxLayout()
            body_layout.setSpacing(12)
            root_layout.addLayout(body_layout, stretch=1)

            # Left pane: filter + icon list
            left_pane = QtWidgets.QVBoxLayout()
            body_layout.addLayout(left_pane, stretch=3)

            self.filter_edit = QtWidgets.QLineEdit()
            self.filter_edit.setPlaceholderText("Filter icons by filename or path...")
            self.filter_edit.setClearButtonEnabled(True)
            left_pane.addWidget(self.filter_edit)

            self.list_widget = QtWidgets.QListWidget()
            self.list_widget.setIconSize(QtCore.QSize(24, 24))
            self.list_widget.setUniformItemSizes(True)
            left_pane.addWidget(self.list_widget, stretch=1)

            # Right sidebar: live preview + metadata + browse button
            sidebar = QtWidgets.QFrame()
            sidebar.setFrameShape(QtWidgets.QFrame.Shape.StyledPanel)
            sidebar.setFixedWidth(260)
            side_layout = QtWidgets.QVBoxLayout(sidebar)
            side_layout.setSpacing(10)
            body_layout.addWidget(sidebar, stretch=0)

            preview_title = QtWidgets.QLabel("<b>Selected Icon Preview</b>")
            preview_title.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            side_layout.addWidget(preview_title)

            self.preview_box = QtWidgets.QLabel("No preview")
            self.preview_box.setFixedSize(160, 160)
            self.preview_box.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            self.preview_box.setStyleSheet(
                "background-color: #2b2f36; border: 1px solid #4b5563; border-radius: 12px;"
            )
            preview_wrap = QtWidgets.QHBoxLayout()
            preview_wrap.addStretch()
            preview_wrap.addWidget(self.preview_box)
            preview_wrap.addStretch()
            side_layout.addLayout(preview_wrap)

            self.meta_label = QtWidgets.QLabel("")
            self.meta_label.setWordWrap(True)
            self.meta_label.setTextInteractionFlags(
                QtCore.Qt.TextInteractionFlag.TextSelectableByMouse
            )
            side_layout.addWidget(self.meta_label)

            side_layout.addStretch()

            self.browse_btn = QtWidgets.QPushButton("Browse Computer...")
            side_layout.addWidget(self.browse_btn)

            # Bottom dialog buttons
            btn_box = QtWidgets.QDialogButtonBox(
                QtWidgets.QDialogButtonBox.StandardButton.Ok
                | QtWidgets.QDialogButtonBox.StandardButton.Cancel
            )
            ok_btn = btn_box.button(QtWidgets.QDialogButtonBox.StandardButton.Ok)
            if ok_btn is not None:
                ok_btn.setText("Use Selected Icon")
            root_layout.addWidget(btn_box)

            # Populate candidate icons
            for idx, (ic_path, dims) in enumerate(icons):
                rel = str(ic_path.relative_to(extracted_dir))
                dim_s = f" ({dims[0]}x{dims[1]})" if dims else f" ({ic_path.suffix.lstrip('.').upper()})"
                label = f"{rel}{dim_s}  [Recommended]" if idx == 0 else f"{rel}{dim_s}"
                self._add_icon_item(label=label, value=rel, disk_path=ic_path, dims=dims)

            if self.list_widget.count() > 0:
                self.list_widget.setCurrentRow(0)
                self._update_preview(self.list_widget.currentItem())

            self.list_widget.currentItemChanged.connect(self._on_current_changed)
            self.list_widget.itemDoubleClicked.connect(lambda _item: self._accept_current())
            self.filter_edit.textChanged.connect(self._apply_filter)
            self.browse_btn.clicked.connect(self._browse_external)
            btn_box.accepted.connect(self._accept_current)
            btn_box.rejected.connect(self.reject)

        def _load_pixmap(self, path_str: str) -> QtGui.QPixmap:
            pm = QtGui.QPixmap(path_str)
            if not pm.isNull():
                return pm
            try:
                from PIL import Image  # type: ignore

                with Image.open(path_str) as img:
                    rgba = img.convert("RGBA")
                    data = rgba.tobytes("raw", "RGBA")
                    qimg = QtGui.QImage(
                        data,
                        rgba.width,
                        rgba.height,
                        rgba.width * 4,
                        QtGui.QImage.Format.Format_RGBA8888,
                    ).copy()
                    return QtGui.QPixmap.fromImage(qimg)
            except Exception:
                return QtGui.QPixmap()

        def _add_icon_item(
            self,
            label: str,
            value: str,
            disk_path: Path,
            dims: Optional[tuple[int, int]],
        ) -> QtWidgets.QListWidgetItem:
            item = QtWidgets.QListWidgetItem(label)
            pm = self._load_pixmap(str(disk_path))
            if not pm.isNull():
                item.setIcon(QtGui.QIcon(pm.scaled(24, 24, QtCore.Qt.AspectRatioMode.KeepAspectRatio, QtCore.Qt.TransformationMode.SmoothTransformation)))
            item.setData(QtCore.Qt.ItemDataRole.UserRole, (value, str(disk_path), dims))
            item.setToolTip(value)
            self.list_widget.addItem(item)
            return item

        def _on_current_changed(
            self,
            current: Optional[QtWidgets.QListWidgetItem],
            _previous: Optional[QtWidgets.QListWidgetItem],
        ) -> None:
            self._update_preview(current)

        def _update_preview(self, item: Optional[QtWidgets.QListWidgetItem]) -> None:
            if item is None:
                self.preview_box.clear()
                self.preview_box.setText("No selection")
                self.meta_label.setText("")
                return
            value, path_str, dims = item.data(QtCore.Qt.ItemDataRole.UserRole)
            p = Path(path_str)
            pm = self._load_pixmap(path_str)
            if pm.isNull():
                self.preview_box.clear()
                self.preview_box.setText("Preview unavailable")
                dim_text = "Unknown"
            else:
                scaled = pm.scaled(
                    136,
                    136,
                    QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                    QtCore.Qt.TransformationMode.SmoothTransformation,
                )
                self.preview_box.setText("")
                self.preview_box.setPixmap(scaled)
                if dims:
                    dim_text = f"{dims[0]} × {dims[1]} px"
                else:
                    dim_text = f"{pm.width()} × {pm.height()} px"

            size_text = _format_bytes(p.stat().st_size) if p.is_file() else "?"
            fmt_text = p.suffix.lstrip(".").upper() or "IMG"
            self.meta_label.setText(
                f"<b>File:</b> {p.name}<br>"
                f"<b>Format:</b> {fmt_text} · {dim_text}<br>"
                f"<b>Size:</b> {size_text}<br>"
                f"<b>Path:</b><br><code>{value}</code>"
            )

        def _apply_filter(self, text: str) -> None:
            needle = text.strip().lower()
            first_visible: Optional[int] = None
            for i in range(self.list_widget.count()):
                it = self.list_widget.item(i)
                matches = not needle or needle in it.text().lower()
                it.setHidden(not matches)
                if matches and first_visible is None:
                    first_visible = i
            cur = self.list_widget.currentItem()
            if (cur is None or cur.isHidden()) and first_visible is not None:
                self.list_widget.setCurrentRow(first_visible)

        def _browse_external(self) -> None:
            chosen, _ = QtWidgets.QFileDialog.getOpenFileName(
                self,
                "Choose Custom App Icon",
                str(browse_start_dir),
                "Icons (*.png *.svg *.ico *.xpm);;All Files (*)",
            )
            if not chosen:
                return
            ext_path = Path(chosen)
            dims = install_on_linux._read_png_dimensions(ext_path) if ext_path.suffix.lower() == ".png" else None
            item = self._add_icon_item(
                label=f"{ext_path.name} (Custom file)",
                value=str(ext_path),
                disk_path=ext_path,
                dims=dims,
            )
            self.list_widget.setCurrentItem(item)

        def _accept_current(self) -> None:
            cur = self.list_widget.currentItem()
            if cur is None:
                return
            value, _path_str, _dims = cur.data(QtCore.Qt.ItemDataRole.UserRole)
            self.selected_value = value
            self.accept()

    return IconPickerDialog()


def pick_icon_with_preview(
    extracted_dir: Path,
    icons: list[tuple[Path, Optional[tuple[int, int]]]],
    archive_path: Path,
) -> tuple[bool, Optional[str]]:
    """Show a live-preview icon picker (PyQt6) or fall back to kdialog."""
    try:
        from PyQt6 import QtWidgets

        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(sys.argv[:1])
        dialog = build_qt_icon_picker_dialog(extracted_dir, icons[:30], archive_path.parent)
        accepted = dialog.exec() == QtWidgets.QDialog.DialogCode.Accepted
        if not accepted:
            return False, None
        return True, dialog.selected_value
    except Exception:
        # Fallback to kdialog menu if PyQt6 cannot initialize
        ic_args: list[str] = []
        for idx, (ic_p, dims) in enumerate(icons[:10]):
            rel_ic = str(ic_p.relative_to(extracted_dir))
            dim_s = f" ({dims[0]}x{dims[1]})" if dims else ""
            label = f"{rel_ic}{dim_s} (Recommended)" if idx == 0 else f"{rel_ic}{dim_s}"
            ic_args.extend([rel_ic, label])
        ic_args.extend(["__browse__", "Browse for another icon file on your computer..."])
        ic_res = _kdialog("--menu", "Select the app icon to use:", *ic_args)
        if ic_res.returncode != 0:
            return False, None
        sel_ic = ic_res.stdout.strip()
        if sel_ic == "__browse__":
            ic_file = _kdialog(
                "--getopenfilename",
                str(archive_path.parent),
                "Icons (*.png *.svg *.ico *.xpm);;All Files (*)",
            )
            if ic_file.returncode == 0 and ic_file.stdout.strip():
                return True, ic_file.stdout.strip()
            return True, None
        return True, sel_ic or None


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
            if analysis.is_source:
                go_on = _kdialog(
                    "--warningcontinuecancel",
                    (
                        f"'{archive_path.name}' looks like source code, not a ready-to-run app.\n"
                        "It has to be compiled first, so installing it probably won't work.\n\n"
                        "Look for a Linux download on the app's website instead."
                    ),
                )
                if go_on.returncode != 0:
                    return 0
            exec_rels = [str(p.relative_to(extracted)) for p in analysis.executables]
            default_name = analysis.app_name
            version = analysis.version
            icon_rel = (
                str(analysis.recommended_icon[0].relative_to(extracted))
                if analysis.recommended_icon
                else "(none)"
            )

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

            suggested_cat = install_on_linux.suggest_category(chosen_name, analysis.desktop_meta.categories)
            cat_items: list[str] = []
            ordered_cats = sorted(
                install_on_linux.START_MENU_CATEGORIES,
                key=lambda pair: 0 if pair[1] == suggested_cat else 1,
            )
            for label, cat_val in ordered_cats:
                display = f"{label} (Recommended)" if cat_val == suggested_cat else label
                cat_items.extend([cat_val, display])
            cat_res = _kdialog(
                "--menu",
                f"Choose which Start Menu folder to put '{chosen_name}' in:",
                *cat_items,
            )
            if cat_res.returncode != 0:
                return 0
            chosen_category = cat_res.stdout.strip() or suggested_cat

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
            if analysis.icons:
                ok_ic, chosen_icon = pick_icon_with_preview(extracted, analysis.icons, archive_path)
                if not ok_ic:
                    return 0
            else:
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
    except Exception as exc:
        _kdialog("--error", f"Failed to inspect archive:\n{exc}")
        return 1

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
                category_override=chosen_category,
            )
            _kdialog(
                "--msgbox",
                f"Created .deb package successfully!\n\nPackage: {res['deb_path']}\nExecutable: {res['exec_rel']}\nIcon: {res['icon']}"
                + (f"\n\nNote: {res['note']}" if res["note"] else ""),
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
                category_override=chosen_category,
            )
            _kdialog(
                "--msgbox",
                (
                    f"'{res['app_name']}' is now installed via .deb!\n\n"
                    f".deb file: {res['deb_path']}\n"
                    f"Start Menu: Added to Applications menu\n"
                    f"Desktop icon: {res['desktop_shortcut'] or '(skipped)'}"
                    + (f"\n\nNote: {res['note']}" if res["note"] else "")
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
                category_override=chosen_category,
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
