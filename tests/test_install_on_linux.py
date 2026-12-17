#!/usr/bin/env python3
"""Unit and integration tests for install-on-linux."""

from __future__ import annotations

import contextlib
import dataclasses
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
from unittest import mock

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
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow not installed")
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


SH = b"#!/bin/sh\necho hi\n"


def elf_header(machine: int) -> bytes:
    """A minimal little-endian 64-bit ELF header for the given machine type."""
    return b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, machine)


class SafetyTests(unittest.TestCase):
    """Each test covers a bug that once removed, replaced or broke something."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = install_on_linux.detect_environment()

    def archive(self, name: str, *entries: tuple) -> Path:
        """Create a tar.gz from (name, data, mode) files, (name, "dir", mode) and (name, "->", target)."""
        path = self.tmp / name
        with tarfile.open(path, "w:gz") as tf:
            for entry_name, data, extra in entries:
                info = tarfile.TarInfo(entry_name)
                if data == "->":
                    info.type, info.linkname = tarfile.SYMTYPE, extra
                    tf.addfile(info)
                elif data == "hard":
                    info.type, info.linkname = tarfile.LNKTYPE, extra
                    tf.addfile(info)
                elif data == "dir":
                    info.type, info.mode = tarfile.DIRTYPE, extra
                    tf.addfile(info)
                else:
                    add_tar_bytes(tf, entry_name, data, mode=extra)
        return path

    def extract(self, archive: Path) -> Path:
        out = Path(tempfile.mkdtemp(dir=self.tmp)) / "in" / "out"
        install_on_linux.safe_extract_archive(archive, out)
        return out

    def setup_app(self, archive: Path, **overrides) -> dict:
        out = Path(tempfile.mkdtemp(dir=self.tmp)) / "out"
        strip_dir = install_on_linux.safe_extract_archive(archive, out)
        category = overrides.pop("category", None)
        info = install_on_linux.inspect_extracted_dir(archive, out, strip_dir, category_override=category)
        return install_on_linux.install_direct_setup(
            out, info, info.recommended_exec, info.recommended_icon, overrides.pop("env", self.env), self.home, **overrides
        )

    def home_files(self) -> list[str]:
        return sorted(str(p.relative_to(self.home)) for p in self.home.rglob("*") if not p.is_dir() and p.name != "icon-theme.cache")

    def build_deb(self, archive: Path, *args: str) -> Path:
        if not self.env.has_dpkg_deb:
            self.skipTest("dpkg-deb not installed")
        out = Path(tempfile.mkdtemp(dir=self.tmp)) / "out.deb"
        self.assertEqual(install_on_linux.main(["deb", str(archive), "-o", str(out), *args]), 0)
        return out

    def deb_field(self, deb: Path, field: str) -> str:
        res = subprocess.run(["dpkg-deb", "-f", str(deb), field], capture_output=True, text=True, check=True)
        return res.stdout.strip()

    # --- uninstall

    def test_uninstall_refuses_packages_it_did_not_install(self) -> None:
        env = dataclasses.replace(self.env, has_apt=True, has_sudo=True)
        real_run = subprocess.run
        commands: list[list[str]] = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            return real_run(cmd, *args, **kwargs) if cmd[0] == "dpkg-query" else subprocess.CompletedProcess(cmd, 0)

        with mock.patch.dict(os.environ, HOME=str(self.home)), mock.patch("subprocess.run", fake_run):
            with self.assertRaisesRegex(RuntimeError, "not installed by Install on Linux"):
                install_on_linux.uninstall_app("python3", env)
            self.assertFalse(install_on_linux.uninstall_app("../../etc", env))
            self.assertFalse(install_on_linux.uninstall_app("--purge", env))
        self.assertFalse([c for c in commands if "apt-get" in c])

    def test_package_is_recognised_after_a_real_install(self) -> None:
        deb = self.build_deb(self.archive("zz-demo-app-1.0.tar.gz", ("zz/zz-demo-app", SH, 0o755)))
        root = self.tmp / "root"
        admin = root / "var/lib/dpkg"
        (admin / "info").mkdir(parents=True)
        (admin / "updates").mkdir()
        (admin / "status").write_text("")
        dpkg = ["dpkg", f"--root={root}", "--force-not-root", "--force-script-chrootless", "--force-bad-path"]
        res = subprocess.run([*dpkg, "--log=/dev/null", "-i", str(deb)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        with mock.patch.dict(os.environ, DPKG_ADMINDIR=str(admin)):
            self.assertTrue(install_on_linux.is_managed_deb("zz-demo-app"))
            self.assertEqual(install_on_linux.choose_deb_name("zz-demo-app"), "zz-demo-app")
            subprocess.run([*dpkg, "--log=/dev/null", "-r", "zz-demo-app"], capture_output=True, check=True)
            self.assertFalse(install_on_linux.is_managed_deb("zz-demo-app"))

    def test_uninstall_removes_every_icon_size(self) -> None:
        def three_sizes(icon_src, dims, root, slug):
            for size in (512, 256, 128):
                dest = root / f"{size}x{size}" / "apps" / f"{slug}.png"
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(b"png")
            return root / "256x256" / "apps" / f"{slug}.png"

        other = self.home / ".local/share/icons/hicolor/128x128/apps/big.other.png"
        other.parent.mkdir(parents=True)
        other.write_bytes(b"keep")
        app = self.archive("big-1.0.tar.gz", ("big/big", SH, 0o755), ("big/big.png", make_minimal_png(1024, 1024), 0o644))
        with mock.patch.object(install_on_linux, "install_png_into_hicolor", three_sizes):
            self.setup_app(app)
        self.assertTrue(install_on_linux.uninstall_app("big", self.env, home=self.home))
        self.assertEqual(self.home_files(), [str(other.relative_to(self.home))])

    # --- setup mode never replaces other people's files

    def test_setup_keeps_files_it_did_not_install(self) -> None:
        app = self.archive("tool-1.0.tar.gz", ("tool/tool", SH, 0o755))
        precious = self.home / "precious"
        precious.write_text("mine")
        bin_dir = self.home / ".local/bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "tool").symlink_to(precious)
        data = self.home / ".local/opt/tool/data"
        data.parent.mkdir(parents=True)
        data.write_text("mine")
        before = self.home_files()
        with self.assertRaisesRegex(RuntimeError, "Nothing was changed"):
            self.setup_app(app)
        (bin_dir / "tool").unlink()
        with self.assertRaisesRegex(RuntimeError, "Nothing was changed"):
            self.setup_app(app)
        self.assertEqual(precious.read_text(), "mine")
        self.assertEqual(data.read_text(), "mine")
        self.assertEqual(self.home_files(), [f for f in before if f != ".local/bin/tool"])

    def test_setup_keeps_someone_elses_desktop_file(self) -> None:
        desktop = self.home / "Desktop"
        desktop.mkdir()
        (desktop / "Tool.desktop").write_text("[Desktop Entry]\nExec=/usr/bin/other\n")
        app = self.archive("tool-1.0.tar.gz", ("tool/tool", SH, 0o755))
        for _ in range(2):
            res = self.setup_app(app)
            self.assertEqual(Path(res["desktop_shortcut"]).name, "Tool (2).desktop")
        install_on_linux.uninstall_app("tool", self.env, home=self.home)
        self.assertEqual(self.home_files(), ["Desktop/Tool.desktop"])

    def test_setup_upgrade_replaces_old_version(self) -> None:
        self.setup_app(self.archive("tool-1.0.tar.gz", ("tool/tool", SH, 0o755), ("tool/old", b"x", 0o644)))
        self.setup_app(self.archive("tool-2.0.tar.gz", ("tool/tool", SH, 0o755)), create_desktop=False)
        self.assertFalse((self.home / ".local/opt/tool/old").exists())
        self.assertFalse((self.home / "Desktop/Tool.desktop").exists())
        self.assertEqual(install_on_linux.list_installed_apps(home=self.home)[0]["version"], "2.0")
        install_on_linux.uninstall_app("tool", self.env, home=self.home)
        self.assertEqual(self.home_files(), [])

    def test_failed_setup_puts_everything_back(self) -> None:
        new = self.archive("tool-2.0.tar.gz", ("tool/tool", SH, 0o755))
        with mock.patch.object(install_on_linux, "validate_desktop_file", return_value=(False, "bad")):
            with self.assertRaisesRegex(RuntimeError, "validation"):
                self.setup_app(new)
            self.assertEqual(self.home_files(), [])
        self.setup_app(self.archive("tool-1.0.tar.gz", ("tool/tool", SH, 0o755), ("tool/old", b"x", 0o644)))
        before = {f: (self.home / f).read_bytes() for f in self.home_files()}
        with mock.patch.object(install_on_linux, "validate_desktop_file", return_value=(False, "bad")):
            with self.assertRaises(RuntimeError):
                self.setup_app(new)
        self.assertEqual({f: (self.home / f).read_bytes() for f in self.home_files()}, before)

    def test_unknown_bundled_category_falls_back(self) -> None:
        entry = b"[Desktop Entry]\nType=Application\nName=Tool\nExec=tool\nCategories=Nonsense;\n"
        app = self.archive("tool-1.0.tar.gz", ("tool/tool", SH, 0o755), ("tool/tool.desktop", entry, 0o644))

        def validate(path, _env):
            return "Nonsense" not in path.read_text(), "unregistered category"

        with mock.patch.object(install_on_linux, "validate_desktop_file", validate):
            res = self.setup_app(app)
        self.assertIn("Categories=Utility;", Path(res["start_menu"]).read_text())

    # --- extraction

    def test_links_cannot_write_outside(self) -> None:
        through = self.archive("a.tar.gz", ("x/a", "->", "."), ("x/b", "->", "a/.."), ("x/b/PWNED", b"x", 0o644))
        chain = self.archive("b.tar.gz", ("x/f", SH, 0o755), ("x/a", "->", "."), ("x/b", "->", "a/../.."))
        late = self.archive("c.tar.gz", ("x/b/f", SH, 0o755), ("x/b", "->", "y"))
        absolute = self.archive("d.tar.gz", ("x/f", SH, 0o755), ("x/b", "->", "/etc"))
        for bad in (through, chain, late, absolute):
            with self.subTest(bad.name), self.assertRaisesRegex(RuntimeError, "Refusing"):
                self.extract(bad)
        self.assertEqual(list(self.tmp.rglob("PWNED")), [])

    def test_ordinary_links_still_work(self) -> None:
        out = self.extract(
            self.archive(
                "ok.tar.gz",
                ("x/lib/libz.so.1", b"lib", 0o644),
                ("x/lib/libz.so", "->", "libz.so.1"),
                ("x/lib64", "->", "lib"),
                ("x/bin/app", SH, 0o755),
                ("x/bin/app2", "hard", "x/bin/app"),
                ("x/zlink", "hard", "x/lib/libz.so"),
            )
        )
        self.assertEqual((out / "lib64/libz.so").read_bytes(), b"lib")
        self.assertEqual((out / "bin/app2").read_bytes(), SH)
        self.assertEqual((out / "zlink").read_bytes(), b"lib")

    def test_hidden_files_and_readonly_folders(self) -> None:
        out = self.extract(
            self.archive(
                "x.tar.gz",
                ("./app", SH, 0o755),
                ("./.env", b"x", 0o644),
                ("./ro", "dir", 0o555),
                ("./ro/.keep", b"x", 0o444),
            )
        )
        self.assertEqual(sorted(p.name for p in out.rglob("*")), [".env", ".keep", "app", "ro"])

    def test_zst_archive(self) -> None:
        if not install_on_linux.shutil.which("zstd"):
            self.skipTest("zstd not installed")
        plain = self.tmp / "z.tar"
        with tarfile.open(plain, "w") as tf:
            add_tar_bytes(tf, "./app", SH, 0o755)
            add_tar_bytes(tf, "./.env", b"x")
        subprocess.run(["zstd", "-q", str(plain), "-o", str(self.tmp / "z.tar.zst")], check=True)
        out = self.extract(self.tmp / "z.tar.zst")
        self.assertEqual(sorted(p.name for p in out.iterdir()), [".env", "app"])

    def test_damaged_archive_gives_a_clear_error(self) -> None:
        good = self.archive("good.tar.gz", ("x/app", os.urandom(50000), 0o755)).read_bytes()
        cases = {"junk.tar.gz": b"nope", "cut.tar.gz": good[:20000], "junk.tar.bz2": b"BZh91AY&SYxxxx", "junk.tar.zst": b"no"}
        for name, data in cases.items():
            if name.endswith(".zst") and not install_on_linux.shutil.which("zstd"):
                continue
            path = self.tmp / name
            path.write_bytes(data)
            err = io.StringIO()
            with self.subTest(name), contextlib.redirect_stderr(err):
                self.assertEqual(install_on_linux.main(["inspect", str(path)]), 1)
                self.assertIn("damaged", err.getvalue())

    # --- packages

    def test_deb_files_are_usable_by_everyone(self) -> None:
        deb = self.build_deb(
            self.archive("priv-1.0.tar.gz", ("p/priv", SH, 0o700), ("p/data", b"x", 0o600), ("p/open", b"x", 0o666))
        )
        listing = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
        modes = {line.split("/opt/priv/")[1]: line[:10] for line in listing.splitlines() if "/opt/priv/" in line}
        self.assertEqual(modes["priv"], "-rwxr-xr-x")
        self.assertEqual(modes["data"], "-rw-r--r--")
        self.assertEqual(modes["open"], "-rw-r--r--")

    def test_deb_never_takes_a_system_package_name(self) -> None:
        if not install_on_linux._deb_name_taken("dpkg"):
            self.skipTest("Not running on a Debian/Ubuntu host")
        deb = self.build_deb(self.archive("dpkg-9.0.tar.gz", ("d/dpkg", SH, 0o755)))
        self.assertEqual(self.deb_field(deb, "Package"), "dpkg-local")

    def test_non_latin_names_stay_apart(self) -> None:
        names = [install_on_linux.infer_name_and_version(Path(n))[0] for n in ("微信-4.0.tar.gz", "钉钉-7.0.tar.gz")]
        self.assertEqual(len(set(names)), 2)
        self.assertEqual(install_on_linux.sanitize_slug("Café Player"), "cafe-player")
        for name in names:
            self.assertRegex(name, r"^app-[0-9a-f]{8}$")

    def test_architecture_comes_from_the_app(self) -> None:
        foreign, machine = ("arm64", 0xB7) if self.env.arch != "arm64" else ("amd64", 0x3E)
        app = self.archive("armapp-1.0.tar.gz", ("a/armapp", elf_header(machine), 0o755))
        self.assertEqual(self.deb_field(self.build_deb(app), "Architecture"), foreign)
        err = io.StringIO()
        with mock.patch.dict(os.environ, HOME=str(self.home)), contextlib.redirect_stderr(err):
            self.assertEqual(install_on_linux.main([str(app), "--type", "setup"]), 1)
        self.assertIn(f"built for {foreign}", err.getvalue())
        self.assertEqual(self.home_files(), [])

    def test_source_code_is_not_installed(self) -> None:
        source = self.archive("src-1.0.tar.gz", ("s/configure", SH, 0o755), ("s/main.c", b"x", 0o644))
        err = io.StringIO()
        with mock.patch.dict(os.environ, HOME=str(self.home)), contextlib.redirect_stderr(err):
            self.assertEqual(install_on_linux.main([str(source), "--type", "setup"]), 1)
        self.assertIn("source code", err.getvalue())
        built = self.extract(self.archive("b.tar.gz", ("s/configure", SH, 0o755), ("s/app", elf_header(0x3E), 0o755)))
        self.assertFalse(install_on_linux.looks_like_source(built))

    def test_downgrade_is_allowed(self) -> None:
        commands: list[list[str]] = []

        def fake_run(cmd, *args, **kwargs):
            commands.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        info = mock.Mock(slug="tool", app_name="Tool")
        env = dataclasses.replace(self.env, has_apt=True, has_sudo=True)
        with mock.patch.dict(os.environ, HOME=str(self.home)), mock.patch("subprocess.run", fake_run):
            install_on_linux.install_deb_package(self.tmp / "t.deb", info, env, create_desktop=False)
        self.assertIn("--allow-downgrades", next(c for c in commands if "apt-get" in c))

    # --- menu entries and options

    def test_launch_options_are_kept(self) -> None:
        def command(exec_hint: str, hidden: bool = False) -> str:
            meta = install_on_linux.DesktopMetadata("T", "", "", False, exec_hint=exec_hint, hidden=hidden)
            return install_on_linux.build_exec_command("/b/tool", meta, Path("/x/tool"))

        self.assertEqual(command(""), "/b/tool %U")
        self.assertEqual(command("/opt/t/tool --no-sandbox %F"), "/b/tool --no-sandbox %F")
        self.assertEqual(command("env A=1 tool --x %i"), "env A=1 /b/tool --x %U")
        self.assertEqual(command('tool "--title=a b"'), '/b/tool "--title=a b" %U')
        self.assertEqual(command("other --flag"), "/b/tool %U")
        self.assertEqual(command("tool --app=/usr/share/t"), "/b/tool %U")
        self.assertEqual(command("tool --open-url %U", hidden=True), "/b/tool %U")

    def test_visible_menu_entry_beats_url_handler(self) -> None:
        entry = "[Desktop Entry]\nType=Application\nName={}\nExec=tool {}\n{}"
        app = self.archive(
            "tool-1.0.tar.gz",
            ("t/tool", SH, 0o755),
            ("t/tool-url-handler.desktop", entry.format("Tool URL", "--open-url", "NoDisplay=true\n").encode(), 0o644),
            ("t/tool.desktop", entry.format("Tool", "--fast", "").encode(), 0o644),
        )
        res = self.setup_app(app)
        self.assertEqual(res["app_name"], "Tool")
        self.assertIn("/bin/tool --fast %U", Path(res["start_menu"]).read_text())

    def test_options_may_come_before_the_file(self) -> None:
        app = self.archive("tool-1.0.tar.gz", ("t/tool", SH, 0o755))
        with mock.patch.dict(os.environ, HOME=str(self.home), PATH="/usr/bin:/bin"):
            self.assertEqual(install_on_linux.main(["--type", "setup", str(app)]), 0)
        self.assertTrue((self.home / ".local/opt/tool/tool").is_file())

    # --- wizard

    def run_wizard(self, archive: Path, mode: str, cancel: str = "") -> list[tuple[str, ...]]:
        import install_on_linux_gui

        calls: list[tuple[str, ...]] = []
        real_which = install_on_linux_gui.shutil.which

        def fake_which(name: str, *args, **kwargs):
            return "/usr/bin/kdialog" if name == "kdialog" else real_which(name, *args, **kwargs)

        def fake_kdialog(*args: str, title: str = "") -> subprocess.CompletedProcess:
            calls.append(args)
            answer = args[2] if args[0] in ("--inputbox", "--menu") else ""
            return subprocess.CompletedProcess(args, 1 if args[0] == cancel else 0, answer + "\n", "")

        with (
            mock.patch.dict(os.environ, HOME=str(self.home)),
            mock.patch.object(install_on_linux_gui, "_kdialog", fake_kdialog),
            mock.patch.object(install_on_linux_gui, "pick_icon_with_preview", return_value=(True, None)),
            mock.patch.object(install_on_linux_gui.shutil, "which", fake_which),
        ):
            install_on_linux_gui.run_gui(archive, preset_mode=mode)
        return calls

    def test_wizard_setup_and_source_warning(self) -> None:
        icon = ("t/tool.svg", b"<svg/>", 0o644)
        calls = self.run_wizard(self.archive("tool-1.0.tar.gz", ("t/tool", SH, 0o755), icon), "setup")
        self.assertIn("is ready", calls[-1][1])
        self.assertTrue((self.home / ".local/opt/tool/tool").is_file())

        source = self.archive("src-1.0.tar.gz", ("s/configure", SH, 0o755), ("s/main.c", b"x", 0o644))
        calls = self.run_wizard(source, "setup", cancel="--warningcontinuecancel")
        self.assertEqual(len(calls), 1)
        self.assertFalse((self.home / ".local/opt/src").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
