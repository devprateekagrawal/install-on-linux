#!/usr/bin/env python3
"""Unit and integration tests for install-on-linux."""

from __future__ import annotations

import io
import os
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import install_on_linux


def make_minimal_png(width: int, height: int) -> bytes:
    """Create a minimal valid PNG byte stream with given dimensions."""
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanline = b"\x00" + (b"\xff\x00\x00" * width)
    idat = zlib.compress(raw_scanline * height)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    tf.addfile(info, io.BytesIO(data))


class InstallOnLinuxTests(unittest.TestCase):
    def test_infer_name_and_version(self) -> None:
        self.assertEqual(
            install_on_linux.infer_name_and_version(Path("Obsidian-1.7.7.tar.gz")),
            ("obsidian", "Obsidian", "1.7.7"),
        )
        self.assertEqual(
            install_on_linux.infer_name_and_version(Path("MyApp_2.4.1-linux-x86_64.tar.gz")),
            ("myapp", "MyApp", "2.4.1"),
        )
        slug, app_name, ver = install_on_linux.infer_name_and_version(Path("cooltool.tar.gz"))
        self.assertEqual(slug, "cooltool")
        self.assertEqual(app_name, "Cooltool")
        self.assertEqual(ver, "1.0.0")

    def test_safe_extract_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_tar = tmp_path / "evil.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                add_tar_bytes(tf, "../escape.txt", b"pwned")
            with self.assertRaises(RuntimeError):
                install_on_linux.safe_extract_archive(bad_tar, tmp_path / "out")

    def test_safe_extract_strips_root_and_keeps_internal_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "demo-1.2.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "demo-1.2.0/bin/demo", b"#!/bin/sh\necho hi\n", mode=0o755)
                sym = tarfile.TarInfo(name="demo-1.2.0/bin/demo-link")
                sym.type = tarfile.SYMTYPE
                sym.linkname = "demo"
                tf.addfile(sym)

            out = tmp_path / "out"
            stripped = install_on_linux.safe_extract_archive(tar_path, out)
            self.assertEqual(stripped, "demo-1.2.0")
            self.assertTrue((out / "bin" / "demo").is_file())
            self.assertTrue((out / "bin" / "demo-link").is_symlink())

    def test_inspect_exec_and_icon_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "NotePadX-3.1.4-linux-x86_64.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "NotePadX/notepadx", b"#!/bin/sh\necho \"hello:$*\"\n", mode=0o755)
                add_tar_bytes(tf, "NotePadX/uninstall", b"#!/bin/sh\nexit 0\n", mode=0o755)
                add_tar_bytes(tf, "NotePadX/lib/libhelper.so", b"\x7fELF", mode=0o755)
                add_tar_bytes(tf, "NotePadX/icons/small.png", make_minimal_png(16, 16))
                add_tar_bytes(tf, "NotePadX/icons/notepadx.png", make_minimal_png(256, 256))

            extracted = tmp_path / "extracted"
            strip_dir = install_on_linux.safe_extract_archive(tar_path, extracted)
            analysis = install_on_linux.inspect_extracted_dir(tar_path, extracted, strip_dir)

            self.assertEqual(analysis.slug, "notepadx")
            self.assertEqual(analysis.version, "3.1.4")
            self.assertIsNotNone(analysis.recommended_exec)
            self.assertEqual(analysis.recommended_exec.relative_to(extracted), Path("notepadx"))
            self.assertIsNotNone(analysis.recommended_icon)
            icon_path, dims = analysis.recommended_icon
            self.assertEqual(icon_path.relative_to(extracted), Path("icons/notepadx.png"))
            self.assertEqual(dims, (256, 256))

    def test_build_deb_package(self) -> None:
        env = install_on_linux.detect_environment()
        if not env.has_dpkg_deb:
            self.skipTest("dpkg-deb not installed")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "pixel-editor-2.0.1.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "pixel-editor/pixel-editor", b"#!/bin/sh\necho running\n", mode=0o755)
                add_tar_bytes(
                    tf,
                    "pixel-editor/pixel-editor.svg",
                    b'<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"></svg>',
                )

            out_deb = tmp_path / "pixel-editor_2.0.1.deb"
            res = install_on_linux.run_install_or_convert(
                archive_path=tar_path,
                mode="deb",
                install_deb=False,
                output_deb=out_deb,
                name_override=None,
                version_override=None,
                exec_override=None,
                icon_override=None,
                create_start_menu=True,
                create_desktop=False,
            )
            self.assertTrue(out_deb.is_file())
            self.assertEqual(res["slug"], "pixel-editor")

            info = subprocess.run(["dpkg-deb", "-I", str(out_deb)], capture_output=True, text=True, check=True)
            self.assertIn("Package: pixel-editor", info.stdout)
            self.assertIn("Version: 2.0.1", info.stdout)

            contents = subprocess.run(["dpkg-deb", "-c", str(out_deb)], capture_output=True, text=True, check=True)
            self.assertIn("./opt/pixel-editor/pixel-editor", contents.stdout)
            self.assertIn("./usr/local/bin/pixel-editor", contents.stdout)
            self.assertIn("./usr/share/applications/pixel-editor.desktop", contents.stdout)
            self.assertIn("./usr/share/icons/hicolor/scalable/apps/pixel-editor.svg", contents.stdout)

    def test_direct_setup_and_uninstall(self) -> None:
        env = install_on_linux.detect_environment()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_home = tmp_path / "home"
            fake_home.mkdir()
            tar_path = tmp_path / "quick-calc-1.5.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "quick-calc/bin/quick-calc", b"#!/bin/sh\necho \"ARG:$1\"\n", mode=0o755)
                add_tar_bytes(tf, "quick-calc/logo.png", make_minimal_png(128, 128))

            extracted = tmp_path / "extracted"
            strip_dir = install_on_linux.safe_extract_archive(tar_path, extracted)
            analysis = install_on_linux.inspect_extracted_dir(tar_path, extracted, strip_dir)

            res = install_on_linux.install_direct_setup(
                extracted_dir=extracted,
                analysis=analysis,
                exec_path=analysis.recommended_exec,
                icon_choice=analysis.recommended_icon,
                env=env,
                home=fake_home,
                create_start_menu=True,
                create_desktop=True,
            )

            wrapper = Path(res["bin"])
            start_menu = Path(res["start_menu"])
            desktop_shortcut = Path(res["desktop_shortcut"])
            icon_file = Path(res["icon"])

            self.assertTrue(wrapper.is_file())
            self.assertTrue(start_menu.is_file())
            self.assertTrue(desktop_shortcut.is_file())
            self.assertTrue(icon_file.is_file())
            self.assertTrue(bool(desktop_shortcut.stat().st_mode & stat.S_IXUSR))

            run_out = subprocess.run([str(wrapper), "42"], capture_output=True, text=True, check=True)
            self.assertEqual(run_out.stdout.strip(), "ARG:42")

            apps = install_on_linux.list_installed_apps(home=fake_home)
            self.assertEqual(len(apps), 1)
            self.assertEqual(apps[0]["slug"], "quick-calc")

            cache_file = fake_home / ".cache" / "icon-cache.kcache"
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_bytes(b"stale-kde-cache")

            removed = install_on_linux.uninstall_app("quick-calc", env, home=fake_home)
            self.assertTrue(removed)
            self.assertFalse(cache_file.exists())
            self.assertFalse(wrapper.exists())
            self.assertFalse(start_menu.exists())
            self.assertFalse(desktop_shortcut.exists())
            self.assertFalse(Path(res["opt_dir"]).exists())
            self.assertEqual(install_on_linux.list_installed_apps(home=fake_home), [])

    def test_distro_and_capability_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            ub_rel = tmp_path / "ubuntu-os-release"
            ub_rel.write_text('ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 26.04.1 LTS"\n', encoding="utf-8")
            ub_env = install_on_linux.detect_environment(os_release_path=ub_rel)
            self.assertEqual(ub_env.family, "debian")
            self.assertEqual(ub_env.native_pkg_format, "deb")
            if ub_env.has_dpkg_deb:
                self.assertEqual(ub_env.default_type, "deb")
                self.assertIn("deb", ub_env.supported_types)

            fed_rel = tmp_path / "fedora-os-release"
            fed_rel.write_text('ID=fedora\nPRETTY_NAME="Fedora Linux 42"\n', encoding="utf-8")
            fed_env = install_on_linux.detect_environment(os_release_path=fed_rel)
            self.assertEqual(fed_env.family, "fedora")
            self.assertEqual(fed_env.native_pkg_format, "rpm")
            self.assertEqual(fed_env.default_type, "setup")

            arch_rel = tmp_path / "arch-os-release"
            arch_rel.write_text('ID=arch\nPRETTY_NAME="Arch Linux"\n', encoding="utf-8")
            arch_env = install_on_linux.detect_environment(os_release_path=arch_rel)
            self.assertEqual(arch_env.family, "arch")
            self.assertEqual(arch_env.native_pkg_format, "pacman")
            self.assertEqual(arch_env.default_type, "setup")

    def test_cli_defaults_to_deb_without_subcommand(self) -> None:
        env = install_on_linux.detect_environment()
        if env.default_type != "deb":
            self.skipTest("Not running on a Debian/Ubuntu host with dpkg-deb")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "auto-demo-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "auto-demo/auto-demo", b"#!/bin/sh\necho ok\n", mode=0o755)

            rc = install_on_linux.main([str(tar_path)])
            self.assertEqual(rc, 0)
            expected_deb = tmp_path / f"auto-demo_1.0.0_{env.arch}.deb"
            self.assertTrue(expected_deb.is_file())

            # Archive without any icon should auto-generate an SVG badge icon in the .deb
            contents = subprocess.run(["dpkg-deb", "-c", str(expected_deb)], capture_output=True, text=True, check=True)
            self.assertIn("./usr/share/icons/hicolor/scalable/apps/auto-demo.svg", contents.stdout)

    def test_external_icon_file_override(self) -> None:
        env = install_on_linux.detect_environment()
        if env.default_type != "deb":
            self.skipTest("Not running on a Debian/Ubuntu host with dpkg-deb")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "ext-icon-app-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "ext-icon-app/ext-icon-app", b"#!/bin/sh\necho ok\n", mode=0o755)

            ext_png = tmp_path / "custom.png"
            ext_png.write_bytes(make_minimal_png(128, 128))
            out_deb = tmp_path / "ext-icon-app.deb"

            res = install_on_linux.run_install_or_convert(
                archive_path=tar_path,
                mode="deb",
                install_deb=False,
                output_deb=out_deb,
                name_override=None,
                version_override=None,
                exec_override=None,
                icon_override=str(ext_png),
                create_start_menu=True,
                create_desktop=False,
            )
            self.assertEqual(res["icon"], str(ext_png))
            contents = subprocess.run(["dpkg-deb", "-c", str(out_deb)], capture_output=True, text=True, check=True)
            self.assertIn("./usr/share/icons/hicolor/128x128/apps/ext-icon-app.png", contents.stdout)

    def test_prefers_linux_app_icon_over_extension_svgs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "Antigravity-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "Antigravity/antigravity", b"\x7fELF", mode=0o755)
                add_tar_bytes(tf, "Antigravity/resources/app/extensions/git/icon.svg", b"<svg></svg>")
                add_tar_bytes(tf, "Antigravity/resources/app/node_modules/pkg/logo.svg", b"<svg></svg>")
                add_tar_bytes(
                    tf,
                    "Antigravity/resources/app/resources/linux/code.png",
                    make_minimal_png(512, 512),
                )

            extracted = tmp_path / "extracted"
            strip_dir = install_on_linux.safe_extract_archive(tar_path, extracted)
            analysis = install_on_linux.inspect_extracted_dir(tar_path, extracted, strip_dir)

            self.assertIsNotNone(analysis.recommended_icon)
            self.assertEqual(
                analysis.recommended_icon[0].relative_to(extracted),
                Path("resources/app/resources/linux/code.png"),
            )

    def test_qt_icon_picker_preview_sidebar(self) -> None:
        try:
            from PyQt6 import QtWidgets
        except ImportError:
            self.skipTest("PyQt6 not installed")

        import install_on_linux_gui

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

        with tempfile.TemporaryDirectory() as tmp:
            extracted = Path(tmp) / "extracted"
            linux_dir = extracted / "resources" / "app" / "resources" / "linux"
            ext_dir = extracted / "resources" / "app" / "extensions" / "git"
            linux_dir.mkdir(parents=True)
            ext_dir.mkdir(parents=True)

            code_png = linux_dir / "code.png"
            code_png.write_bytes(make_minimal_png(128, 128))
            git_svg = ext_dir / "icon.svg"
            git_svg.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><circle cx="32" cy="32" r="24" fill="blue"/></svg>',
                encoding="utf-8",
            )

            icons = [(code_png, (128, 128)), (git_svg, None)]
            dlg = install_on_linux_gui.build_qt_icon_picker_dialog(extracted, icons, Path(tmp))

            self.assertEqual(dlg.list_widget.count(), 2)
            self.assertIn("code.png", dlg.meta_label.text())
            self.assertFalse(dlg.preview_box.pixmap().isNull())

            dlg.list_widget.setCurrentRow(1)
            app.processEvents()
            self.assertIn("icon.svg", dlg.meta_label.text())
            self.assertFalse(dlg.preview_box.pixmap().isNull())

            dlg._apply_filter("code")
            self.assertFalse(dlg.list_widget.item(0).isHidden())
            self.assertTrue(dlg.list_widget.item(1).isHidden())

            dlg._accept_current()
            self.assertEqual(dlg.selected_value, "resources/app/resources/linux/code.png")
            dlg.close()

    def test_large_1080_png_resized_for_hicolor(self) -> None:
        env = install_on_linux.detect_environment()
        if env.default_type != "deb":
            self.skipTest("Not running on a Debian/Ubuntu host with dpkg-deb")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "bigicon-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "bigicon/bigicon", b"#!/bin/sh\necho ok\n", mode=0o755)
                add_tar_bytes(tf, "bigicon/resources/linux/code.png", make_minimal_png(1080, 1080))

            out_deb = tmp_path / "bigicon.deb"
            install_on_linux.run_install_or_convert(
                archive_path=tar_path,
                mode="deb",
                install_deb=False,
                output_deb=out_deb,
                name_override=None,
                version_override=None,
                exec_override=None,
                icon_override=None,
                create_start_menu=True,
                create_desktop=False,
            )
            contents = subprocess.run(["dpkg-deb", "-c", str(out_deb)], capture_output=True, text=True, check=True)
            self.assertIn("./usr/share/icons/hicolor/512x512/apps/bigicon.png", contents.stdout)
            self.assertIn("./usr/share/icons/hicolor/256x256/apps/bigicon.png", contents.stdout)
            self.assertIn("./usr/share/icons/hicolor/128x128/apps/bigicon.png", contents.stdout)
            self.assertIn("./usr/share/pixmaps/bigicon.png", contents.stdout)

    def test_start_menu_category_selection(self) -> None:
        self.assertEqual(install_on_linux.normalize_category("Development"), "Development;")
        self.assertEqual(install_on_linux.normalize_category("Internet"), "Network;")
        self.assertEqual(install_on_linux.normalize_category("Games"), "Game;")
        self.assertEqual(install_on_linux.suggest_category("Antigravity IDE"), "Development;")

        env = install_on_linux.detect_environment()
        if env.default_type != "deb":
            self.skipTest("Not running on a Debian/Ubuntu host with dpkg-deb")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tar_path = tmp_path / "mytool-1.0.0.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                add_tar_bytes(tf, "mytool/mytool", b"#!/bin/sh\necho ok\n", mode=0o755)

            out_deb = tmp_path / "mytool.deb"
            install_on_linux.run_install_or_convert(
                archive_path=tar_path,
                mode="deb",
                install_deb=False,
                output_deb=out_deb,
                name_override=None,
                version_override=None,
                exec_override=None,
                icon_override=None,
                create_start_menu=True,
                create_desktop=False,
                category_override="Development",
            )
            with tempfile.TemporaryDirectory() as ext_tmp:
                subprocess.run(["dpkg-deb", "-x", str(out_deb), ext_tmp], check=True)
                desktop_txt = (Path(ext_tmp) / "usr/share/applications/mytool.desktop").read_text(encoding="utf-8")
                self.assertIn("Categories=Development;", desktop_txt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
