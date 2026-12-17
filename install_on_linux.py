#!/usr/bin/env python3
"""install-on-linux: Convert .tar.gz (and other tarballs) to .deb by default on
Ubuntu/Debian or set them up directly with Start Menu and Desktop icons.
"""

from __future__ import annotations

import argparse
import configparser
import dataclasses
import gzip
import hashlib
import json
import lzma
import os
import platform
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import zlib
from pathlib import Path
from typing import Optional
from xml.sax.saxutils import escape as xml_escape


SUPPORTED_ARCHIVE_SUFFIXES = (
    ".tar.gz",
    ".tgz",
    ".tar.xz",
    ".txz",
    ".tar.bz2",
    ".tbz2",
    ".tar.zst",
    ".tar",
)

IGNORED_EXEC_NAMES = {
    "uninstall",
    "uninstaller",
    "update",
    "updater",
    "crashreporter",
    "minidump-analyzer",
    "chrome-sandbox",
    "chrome_crashpad_handler",
    "xdg-open",
    "xdg-mime",
    "nacl_helper",
    "nacl_helper_bootstrap",
    "pingsender",
    "glxtest",
    "vaapitest",
    "v4l2test",
    "prelink",
    "qtwebengineprocess",
}

# Files that mark a source-code archive of a program that still has to be compiled.
SOURCE_MARKERS = (
    "configure",
    "configure.ac",
    "Makefile.am",
    "CMakeLists.txt",
    "meson.build",
    "Cargo.toml",
    "go.mod",
)

# ELF e_machine value -> Debian architecture
ELF_MACHINES = {
    0x03: "i386",
    0x15: "ppc64el",
    0x16: "s390x",
    0x28: "armhf",
    0x3E: "amd64",
    0xB7: "arm64",
    0xF3: "riscv64",
}

# Architectures that a PC can usually run besides its own
COMPATIBLE_ARCHES = {"amd64": {"i386"}, "arm64": {"armhf"}, "armel": {"armhf"}}

SLUG_RE = re.compile(r"[a-z0-9][a-z0-9+.-]+")

HICOLOR_STANDARD_SIZES = (16, 22, 24, 32, 48, 64, 96, 128, 192, 256, 512)

START_MENU_CATEGORIES: list[tuple[str, str]] = [
    ("Development", "Development;"),
    ("Utilities", "Utility;"),
    ("Internet", "Network;"),
    ("Graphics", "Graphics;"),
    ("Multimedia", "AudioVideo;"),
    ("Office", "Office;"),
    ("Games", "Game;"),
    ("Science & Math", "Science;Education;"),
    ("System", "System;"),
]

_CATEGORY_ALIASES: dict[str, str] = {
    "development": "Development;",
    "dev": "Development;",
    "ide": "Development;",
    "programming": "Development;",
    "utilities": "Utility;",
    "utility": "Utility;",
    "accessories": "Utility;",
    "internet": "Network;",
    "network": "Network;",
    "web": "Network;",
    "graphics": "Graphics;",
    "multimedia": "AudioVideo;",
    "audiovideo": "AudioVideo;",
    "audio": "AudioVideo;",
    "video": "AudioVideo;",
    "office": "Office;",
    "games": "Game;",
    "game": "Game;",
    "science": "Science;Education;",
    "math": "Science;Education;",
    "science & math": "Science;Education;",
    "education": "Science;Education;",
    "system": "System;",
}


def normalize_category(raw: str) -> str:
    """Convert a friendly Start Menu folder name or raw FreeDesktop category into a valid Categories= value."""
    cleaned = raw.strip()
    if not cleaned:
        return "Utility;"
    mapped = _CATEGORY_ALIASES.get(cleaned.lower())
    if mapped:
        return mapped
    if not cleaned.endswith(";"):
        cleaned += ";"
    return cleaned


def suggest_category(app_name: str, existing: str = "") -> str:
    """Suggest the best Start Menu category based on existing .desktop or app name."""
    if existing and existing.strip() and existing.strip() != "Utility;":
        return existing.strip()
    low = app_name.lower()
    if any(tok in low for tok in ("ide", "code", "studio", "dev", "git", "sdk", "editor")):
        return "Development;"
    if any(tok in low for tok in ("browser", "discord", "slack", "telegram", "mail", "zoom")):
        return "Network;"
    if any(tok in low for tok in ("blender", "gimp", "krita", "inkscape", "pixel", "draw")):
        return "Graphics;"
    if any(tok in low for tok in ("vlc", "obs", "music", "spotify", "audio", "video")):
        return "AudioVideo;"
    if any(tok in low for tok in ("game", "steam", "lutris", "godot")):
        return "Game;"
    return "Utility;"


@dataclasses.dataclass
class DistroInfo:
    """Detected Linux distribution, package tooling, and desktop environment."""

    id: str
    id_like: list[str]
    pretty_name: str
    version_id: str
    family: str  # debian, fedora, arch, suse, alpine, unknown
    native_pkg_format: str  # deb, rpm, pacman, apk, portable
    supported_types: list[str]
    default_type: str  # deb or setup
    arch: str
    desktop: str
    is_kde: bool
    has_dpkg_deb: bool
    has_apt: bool
    has_rpm: bool
    has_pacman: bool
    has_pkexec: bool
    has_sudo: bool
    has_desktop_validate: bool
    has_update_desktop_db: bool
    has_gio: bool
    kbuildsycoca_cmd: Optional[str]
    desktop_dir: Path


@dataclasses.dataclass
class DesktopMetadata:
    """Metadata parsed from an existing .desktop file or synthesized."""

    name: str
    comment: str
    categories: str
    terminal: bool
    mime_type: str = ""
    startup_wm_class: str = ""
    exec_hint: str = ""
    icon_hint: str = ""
    hidden: bool = False


@dataclasses.dataclass
class ArchiveAnalysis:
    """Inspection result for an extracted tarball."""

    archive_path: Path
    slug: str
    app_name: str
    version: str
    strip_top_dir: Optional[str]
    executables: list[Path]
    recommended_exec: Optional[Path]
    icons: list[tuple[Path, Optional[tuple[int, int]]]]
    recommended_icon: Optional[tuple[Path, Optional[tuple[int, int]]]]
    desktop_meta: DesktopMetadata
    total_bytes: int
    is_source: bool = False
    category_chosen: bool = False


def parse_os_release(path: Path = Path("/etc/os-release")) -> dict[str, str]:
    """Parse /etc/os-release into a dictionary."""
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        data[key.strip()] = val
    return data


def detect_arch() -> str:
    """Return Debian-style architecture string for the host."""
    if shutil.which("dpkg"):
        res = subprocess.run(
            ["dpkg", "--print-architecture"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    machine = platform.machine().lower()
    return {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "armv7l": "armhf",
        "i386": "i386",
        "i686": "i386",
        "riscv64": "riscv64",
    }.get(machine, machine or "amd64")


def detect_desktop_dir(home: Optional[Path] = None) -> Path:
    """Find the user's Desktop directory via xdg-user-dir or ~/Desktop."""
    base_home = home or Path.home()
    if home is None and shutil.which("xdg-user-dir"):
        res = subprocess.run(
            ["xdg-user-dir", "DESKTOP"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return Path(res.stdout.strip())
    return base_home / "Desktop"


def detect_environment(
    home: Optional[Path] = None,
    os_release_path: Path = Path("/etc/os-release"),
) -> DistroInfo:
    """Detect Linux distro, supported package formats, and KDE Plasma environment."""
    os_rel = parse_os_release(os_release_path)
    distro_id = os_rel.get("ID", "linux").lower()
    id_like = [x.lower() for x in os_rel.get("ID_LIKE", "").split() if x.strip()]
    pretty_name = os_rel.get("PRETTY_NAME", os_rel.get("NAME", "Unknown Linux"))
    version_id = os_rel.get("VERSION_ID", "")

    all_ids = {distro_id, *id_like}
    if all_ids & {"debian", "ubuntu", "kubuntu", "linuxmint", "pop", "neon", "elementary", "kali", "raspbian"}:
        family = "debian"
        native_pkg_format = "deb"
    elif all_ids & {"fedora", "rhel", "centos", "rocky", "alma"}:
        family = "fedora"
        native_pkg_format = "rpm"
    elif all_ids & {"arch", "manjaro", "endeavouros"}:
        family = "arch"
        native_pkg_format = "pacman"
    elif any("suse" in x for x in all_ids):
        family = "suse"
        native_pkg_format = "rpm"
    elif "alpine" in all_ids:
        family = "alpine"
        native_pkg_format = "apk"
    else:
        family = "unknown"
        native_pkg_format = "portable"

    has_dpkg_deb = shutil.which("dpkg-deb") is not None
    has_apt = shutil.which("apt-get") is not None or shutil.which("apt") is not None
    has_rpm = shutil.which("rpm") is not None or shutil.which("rpmbuild") is not None
    has_pacman = shutil.which("pacman") is not None

    supported_types: list[str] = []
    if has_dpkg_deb:
        supported_types.append("deb")
    supported_types.append("setup")

    # Ubuntu / Debian distros natively support .deb -> automatically default to 'deb'
    default_type = "deb" if (family == "debian" and has_dpkg_deb) else "setup"

    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "")
    is_kde = "kde" in desktop.lower() or "plasma" in desktop.lower()

    kbuild = None
    for candidate in ("kbuildsycoca6", "kbuildsycoca5"):
        if shutil.which(candidate):
            kbuild = candidate
            break

    return DistroInfo(
        id=distro_id,
        id_like=id_like,
        pretty_name=pretty_name,
        version_id=version_id,
        family=family,
        native_pkg_format=native_pkg_format,
        supported_types=supported_types,
        default_type=default_type,
        arch=detect_arch(),
        desktop=desktop or "unknown",
        is_kde=is_kde,
        has_dpkg_deb=has_dpkg_deb,
        has_apt=has_apt,
        has_rpm=has_rpm,
        has_pacman=has_pacman,
        has_pkexec=shutil.which("pkexec") is not None,
        has_sudo=shutil.which("sudo") is not None,
        has_desktop_validate=shutil.which("desktop-file-validate") is not None,
        has_update_desktop_db=shutil.which("update-desktop-database") is not None,
        has_gio=shutil.which("gio") is not None,
        kbuildsycoca_cmd=kbuild,
        desktop_dir=detect_desktop_dir(home=home),
    )


def strip_archive_suffix(filename: str) -> str:
    """Strip known tar archive extensions from a filename."""
    lower = filename.lower()
    for suffix in SUPPORTED_ARCHIVE_SUFFIXES:
        if lower.endswith(suffix):
            return filename[: -len(suffix)]
    return Path(filename).stem


def sanitize_slug(name: str) -> str:
    """Normalize a string into a valid Debian package / file slug."""
    # "Café" -> "cafe"; letters with no Latin form (e.g. Chinese) are dropped below
    decomposed = unicodedata.normalize("NFKD", name)
    latin = "".join(c for c in decomposed if not unicodedata.combining(c))
    dropped_letters = any(ord(c) > 127 and c.isalnum() for c in latin)
    slug = latin.lower()
    slug = re.sub(r"[^a-z0-9+.-]+", "-", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip("-.")
    if dropped_letters:
        # Keep different names apart, so one app never replaces another
        digest = hashlib.sha1(name.strip().encode("utf-8", "surrogatepass")).hexdigest()[:8]
        slug = f"{slug.rstrip('-.') or 'app'}-{digest}"
    if not slug or not slug[0].isalnum():
        slug = f"app-{slug}" if slug else "custom-app"
    if len(slug) < 2:
        slug = f"{slug}-app"
    return slug


def sanitize_deb_version(version: str) -> str:
    """Normalize version string so dpkg-deb accepts it."""
    ver = re.sub(r"[^0-9A-Za-z.+~:-]+", ".", version).strip(".-:")
    if not ver or not ver[0].isdigit():
        return "1.0.0"
    return ver


def infer_name_and_version(archive_path: Path) -> tuple[str, str, str]:
    """Infer (slug, human_app_name, version) from a tarball filename."""
    stem = strip_archive_suffix(archive_path.name)
    # Strip trailing platform/arch tokens before parsing version
    noise_tokens = (
        r"(?:linux|ubuntu|debian|gnu|x86_64|x86-64|amd64|x64|x86|i686|i386|arm64|aarch64|portable|bin|release)"
    )
    cleaned = re.sub(rf"(?:[-_.]{noise_tokens})+$", "", stem, flags=re.IGNORECASE)

    match = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9._+\s-]*?)[-_ ]v?(\d+(?:\.\d+)+(?:[A-Za-z0-9.~+-]*?))?$",
        cleaned,
    )
    if match and match.group(2):
        raw_name = match.group(1)
        raw_ver = match.group(2)
    else:
        ver_match = re.search(r"[-_ ]v?(\d+(?:\.\d+)+[A-Za-z0-9.~+-]*)", cleaned)
        if ver_match:
            raw_ver = ver_match.group(1)
            raw_name = cleaned[: ver_match.start()] or cleaned
        else:
            raw_name = cleaned
            raw_ver = "1.0.0"

    raw_name = re.sub(rf"(?:[-_.]{noise_tokens})+$", "", raw_name, flags=re.IGNORECASE)
    raw_name = raw_name.strip("-_. ") or "custom-app"

    slug = sanitize_slug(raw_name)
    words = re.split(r"[-_.\s]+", raw_name)
    app_name = " ".join(w if any(c.isupper() for c in w[1:]) else w.capitalize() for w in words if w)
    version = sanitize_deb_version(raw_ver)
    return slug, app_name or slug, version


def _archive_parts(raw_name: str) -> tuple[str, ...]:
    """Split an archive member name into clean path parts, refusing unsafe ones."""
    if raw_name.startswith("/"):
        raise RuntimeError(f"Refusing unsafe archive member path: {raw_name}")
    parts = tuple(p for p in raw_name.split("/") if p not in ("", "."))
    if ".." in parts:
        raise RuntimeError(f"Refusing unsafe archive member path: {raw_name}")
    return parts


def detect_single_top_dir(names: list[str]) -> Optional[str]:
    """Return the single top-level directory name if all archive entries share it."""
    top_parts: set[str] = set()
    has_nested = False
    for raw_name in names:
        parts = [p for p in raw_name.split("/") if p not in ("", ".")]
        if not parts:
            continue
        top_parts.add(parts[0])
        if len(parts) > 1:
            has_nested = True
        if len(top_parts) > 1:
            return None
    if len(top_parts) == 1 and has_nested:
        return next(iter(top_parts))
    return None


def safe_extract_archive(archive_path: Path, dest_dir: Path) -> Optional[str]:
    """Safely extract a tarball into dest_dir, stripping a single root folder if present.

    Returns the stripped top-level folder name, or None.
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    damaged = f"'{archive_path.name}' is damaged or is not a supported archive."

    with tempfile.TemporaryDirectory(prefix="install-on-linux-unzstd-") as tmp:
        tar_path = archive_path
        if archive_path.name.lower().endswith(".tar.zst"):
            if not shutil.which("zstd"):
                raise RuntimeError("Extracting .tar.zst requires the 'zstd' command (sudo apt install zstd).")
            tar_path = Path(tmp) / "archive.tar"
            res = subprocess.run(
                ["zstd", "-d", "-q", "-f", "-o", str(tar_path), "--", str(archive_path.resolve())],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"{damaged} ({res.stderr.strip()})")
        try:
            return _extract_tar(tar_path, dest_dir)
        except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, gzip.BadGzipFile) as exc:
            raise RuntimeError(damaged) from exc
        except OSError as exc:
            if exc.errno is None:  # bz2 reports bad data as a plain OSError
                raise RuntimeError(damaged) from exc
            raise


def _extract_tar(tar_path: Path, dest_dir: Path) -> Optional[str]:
    """Extract a tar file. Links are only created at the end, so nothing is written through one."""
    links: dict[tuple[str, ...], str] = {}
    dir_modes: dict[Path, int] = {}

    with tarfile.open(tar_path, mode="r:*") as tf:
        members = tf.getmembers()
        strip_dir = detect_single_top_dir([m.name for m in members])

        def relative_parts(name: str) -> tuple[str, ...]:
            parts = _archive_parts(name)
            return parts[1:] if strip_dir and parts[:1] == (strip_dir,) else parts

        for member in members:
            parts = relative_parts(member.name)
            if not parts:
                continue
            if any(parts[:i] in links for i in range(1, len(parts))):
                raise RuntimeError(f"Refusing archive path that goes through a link: {member.name}")
            target_path = dest_dir.joinpath(*parts)

            if member.isdir():
                if parts in links:
                    raise RuntimeError(f"Refusing archive folder that replaces a link: {member.name}")
                target_path.mkdir(parents=True, exist_ok=True)
                dir_modes[target_path] = member.mode
                continue
            if not (member.issym() or member.islnk() or member.isreg()):
                continue

            source_parts: tuple[str, ...] = ()
            if member.islnk():
                source_parts = relative_parts(member.linkname)
                if source_parts == parts:
                    continue

            # A later entry with the same name replaces the earlier one
            links.pop(parts, None)
            if target_path.is_dir():
                raise RuntimeError(f"Refusing archive entry that replaces a folder: {member.name}")
            target_path.unlink(missing_ok=True)
            target_path.parent.mkdir(parents=True, exist_ok=True)

            if member.issym():
                if member.linkname.startswith("/"):
                    raise RuntimeError(f"Refusing absolute symlink in archive: {member.name} -> {member.linkname}")
                links[parts] = member.linkname
            elif member.islnk():
                if source_parts in links:
                    source_dir = "/".join(source_parts[:-1])
                    links[parts] = os.path.relpath(
                        os.path.join(source_dir, links[source_parts]), "/".join(parts[:-1]) or "."
                    )
                    continue
                source_path = dest_dir.joinpath(*source_parts)
                if any(source_parts[:i] in links for i in range(1, len(source_parts))) or not source_path.is_file():
                    raise RuntimeError(f"Archive has a hard link to a missing file: {member.name}")
                os.link(source_path, target_path)
            else:
                src = tf.extractfile(member)
                assert src is not None
                with src, open(target_path, "wb") as out_f:
                    shutil.copyfileobj(src, out_f)
                os.chmod(target_path, (member.mode & 0o777) | 0o400)

    for parts, linkname in links.items():
        link_path = dest_dir.joinpath(*parts)
        link_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(linkname, link_path)
    dest_real = os.path.realpath(dest_dir)
    for parts, linkname in links.items():
        resolved = os.path.realpath(dest_dir.joinpath(*parts))
        if os.path.commonpath([dest_real, resolved]) != dest_real:
            raise RuntimeError(f"Refusing escaping symlink in archive: {'/'.join(parts)} -> {linkname}")

    for dir_path, mode in dir_modes.items():
        # Always keep folders usable by their owner, or the app could not be copied or removed
        os.chmod(dir_path, (mode & 0o777) | 0o700)

    return strip_dir


def parse_existing_desktop_file(path: Path) -> Optional[DesktopMetadata]:
    """Extract metadata from a .desktop file bundled inside the tarball."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # preserve case
    try:
        parser.read(path, encoding="utf-8")
    except Exception:
        return None
    if not parser.has_section("Desktop Entry"):
        return None
    sec = parser["Desktop Entry"]
    name = sec.get("Name", "").strip()
    if not name:
        return None
    return DesktopMetadata(
        name=name,
        comment=sec.get("Comment", "").strip(),
        categories=sec.get("Categories", "Utility;").strip() or "Utility;",
        terminal=sec.get("Terminal", "false").strip().lower() == "true",
        mime_type=sec.get("MimeType", "").strip(),
        startup_wm_class=sec.get("StartupWMClass", "").strip(),
        exec_hint=sec.get("Exec", "").strip(),
        icon_hint=sec.get("Icon", "").strip(),
        hidden=(
            sec.get("NoDisplay", "false").strip().lower() == "true"
            or sec.get("Hidden", "false").strip().lower() == "true"
            or sec.get("Type", "Application").strip() != "Application"
        ),
    )


def _split_exec_hint(exec_hint: str) -> tuple[list[str], list[str]]:
    """Split a .desktop Exec= value into (environment assignments, command tokens)."""
    raw = exec_hint.replace("\\\\", "\\")
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    env_vars: list[str] = []
    if tokens and Path(tokens[0]).name == "env":
        tokens = tokens[1:]
        while tokens and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            env_vars.append(tokens.pop(0))
    return env_vars, tokens


def _quote_desktop_arg(arg: str) -> str:
    """Quote one argument for a .desktop Exec= line."""
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", arg):
        return arg
    quoted = re.sub(r'(["`$\\])', r"\\\1", arg)
    return '"' + quoted.replace("\\", "\\\\") + '"'


def build_exec_command(command: str, meta: DesktopMetadata, exec_path: Path) -> str:
    """Build the Exec= line, keeping the launch options from the app's own .desktop file."""
    fallback = f"{_quote_desktop_arg(command)} %U"
    if not meta.exec_hint or meta.hidden:
        return fallback
    env_vars, tokens = _split_exec_hint(meta.exec_hint)
    if not tokens or Path(tokens[0]).name.lower() != exec_path.name.lower():
        return fallback  # the options belong to a different program
    args = [a for a in tokens[1:] if not re.fullmatch(r"%[a-zA-Z]", a)]
    if any(a.startswith("/") or "=/" in a for a in [*args, *env_vars]):
        return fallback  # they point to a folder this app is not installed in
    file_code = next((a for a in tokens[1:] if a in ("%f", "%F", "%u", "%U")), "%U")
    words = [*(["env", *env_vars] if env_vars else []), command, *args]
    return " ".join([*(_quote_desktop_arg(w) for w in words), file_code])


def read_elf_arch(path: Path) -> Optional[str]:
    """Return the Debian architecture an ELF file is built for, or None."""
    try:
        with open(path, "rb") as f:
            head = f.read(20)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[5] not in (1, 2):
        return None
    machine = struct.unpack("<H" if head[5] == 1 else ">H", head[18:20])[0]
    return ELF_MACHINES.get(machine)


def detect_app_arch(extracted_dir: Path, exec_path: Path, host_arch: str) -> str:
    """Return the architecture the app was built for (the PC's own if it can't be told)."""
    direct = read_elf_arch(exec_path)
    if direct:
        return direct
    # The main program is a script: look at the programs it ships with
    found: list[str] = []
    for path in extracted_dir.rglob("*"):
        if path.is_symlink() or not path.is_file() or ".so" in path.name.lower():
            continue
        if path.stat().st_mode & 0o111:
            arch = read_elf_arch(path)
            if arch:
                found.append(arch)
    if not found or host_arch in found:
        return host_arch
    return max(sorted(set(found)), key=found.count)


def can_run_arch(app_arch: str, host_arch: str) -> bool:
    return app_arch == host_arch or app_arch in COMPATIBLE_ARCHES.get(host_arch, set())


def choose_package_arch(app_arch: str, host_arch: str) -> str:
    """Return the Architecture: value for a .deb."""
    if app_arch == host_arch or not can_run_arch(app_arch, host_arch):
        return app_arch
    # e.g. a 32-bit app on a 64-bit PC: apt only accepts an i386 package if i386 is enabled
    foreign: list[str] = []
    if shutil.which("dpkg"):
        res = subprocess.run(["dpkg", "--print-foreign-architectures"], capture_output=True, text=True, check=False)
        foreign = res.stdout.split()
    return app_arch if app_arch in foreign else host_arch


def looks_like_source(root: Path) -> bool:
    """Return True for source code that must be compiled first (build files, but no program)."""
    if not any((root / marker).is_file() for marker in SOURCE_MARKERS):
        return False
    return not any(
        p.is_file() and not p.is_symlink() and _is_elf_or_shebang(p)[0] for p in root.rglob("*")
    )


def _is_elf_or_shebang(path: Path) -> tuple[bool, bool]:
    """Return (is_elf, is_shebang) for a regular file."""
    try:
        with open(path, "rb") as f:
            head = f.read(4)
        return head == b"\x7fELF", head.startswith(b"#!")
    except OSError:
        return False, False


def _read_png_dimensions(path: Path) -> Optional[tuple[int, int]]:
    """Read (width, height) from a PNG header without third-party dependencies."""
    try:
        with open(path, "rb") as f:
            header = f.read(24)
        if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
            return None
        width, height = struct.unpack(">II", header[16:24])
        return width, height
    except OSError:
        return None


def find_executables(root: Path, slug: str, desktop_meta: Optional[DesktopMetadata]) -> list[Path]:
    """Find and rank likely main executable files inside an extracted directory."""
    exec_hint_name = ""
    if desktop_meta and desktop_meta.exec_hint:
        _env_vars, hint_tokens = _split_exec_hint(desktop_meta.exec_hint)
        if hint_tokens:
            exec_hint_name = Path(hint_tokens[0]).name.lower()

    candidates: list[tuple[int, int, str, Path]] = []
    for path in root.rglob("*"):
        if path.is_dir() or path.is_symlink():
            continue
        rel = path.relative_to(root)
        name_lower = path.name.lower()

        if name_lower in IGNORED_EXEC_NAMES:
            continue
        if ".so" in name_lower or name_lower.endswith((".dll", ".a", ".o", ".pyc", ".png", ".svg", ".txt", ".md", ".json", ".desktop")):
            continue

        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        has_exec_bit = bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        is_elf, is_shebang = _is_elf_or_shebang(path)

        if not (has_exec_bit or is_elf or is_shebang):
            continue
        # Avoid shared libraries marked +x that didn't match .so check
        if is_elf and any(p.startswith("lib") for p in rel.parts[:-1]) and not has_exec_bit:
            continue

        score = 0
        depth = len(rel.parts) - 1
        stem_lower = path.stem.lower()

        if exec_hint_name and name_lower == exec_hint_name:
            score += 80
        if stem_lower == slug or name_lower == slug:
            score += 60
        elif slug in stem_lower or stem_lower in slug:
            score += 35

        if depth == 0:
            score += 35
        elif depth == 1 and rel.parts[0].lower() in ("bin", "usr"):
            score += 30
        elif depth == 2 and rel.parts[:2] == ("usr", "bin"):
            score += 30
        elif depth > 2:
            score -= depth * 10

        if any(p.lower() in ("lib", "lib64", "libexec", "locales", "resources", "plugins", "tests") for p in rel.parts[:-1]):
            score -= 35

        if has_exec_bit:
            score += 15
        if is_elf:
            score += 10
        elif is_shebang:
            score += 12 if path.suffix in ("", ".sh") else 5

        candidates.append((-score, depth, str(rel), path))

    candidates.sort()
    return [item[3] for item in candidates]


def find_icons(
    root: Path, slug: str, desktop_meta: Optional[DesktopMetadata]
) -> list[tuple[Path, Optional[tuple[int, int]]]]:
    """Find and rank candidate icon files inside the extracted directory."""
    icon_hint = Path(desktop_meta.icon_hint).stem.lower() if (desktop_meta and desktop_meta.icon_hint) else ""
    scored: list[tuple[int, int, str, Path, Optional[tuple[int, int]]]] = []

    for path in root.rglob("*"):
        if path.is_dir() or path.is_symlink():
            continue
        ext = path.suffix.lower()
        if ext not in (".svg", ".png", ".ico", ".xpm"):
            continue

        rel = path.relative_to(root)
        depth = len(rel.parts) - 1
        parts_lower = [p.lower() for p in rel.parts[:-1]]
        stem_lower = path.stem.lower()
        dims: Optional[tuple[int, int]] = _read_png_dimensions(path) if ext == ".png" else None

        # Skip tiny icons (< 24px) unless nothing else exists
        score = 0
        if ext == ".svg":
            score += 55
        elif ext == ".png":
            if dims:
                w, h = dims
                if w == h and w >= 256:
                    score += 50
                elif w == h and w >= 128:
                    score += 45
                elif w == h and w >= 64:
                    score += 35
                elif w >= 32 and h >= 32:
                    score += 20
                else:
                    score -= 10
            else:
                score += 20
        elif ext == ".xpm":
            score += 10
        elif ext == ".ico":
            score += 5

        noisy_dirs = {
            "extensions",
            "node_modules",
            "locales",
            "tests",
            "test",
            "docs",
            "doc",
            "samples",
            "themes",
            "webview",
            "media",
            "coverage",
            "out",
        }
        in_noisy_dir = any(p in noisy_dirs for p in parts_lower)
        if in_noisy_dir:
            score -= 70

        if icon_hint and (stem_lower == icon_hint or icon_hint in stem_lower):
            score += 50
        if stem_lower == slug or slug in stem_lower:
            score += 40
        elif any(tok in stem_lower for tok in ("icon", "logo", "app")):
            score += 20
        elif not in_noisy_dir and stem_lower in ("code", "electron"):
            score += 25

        if parts_lower and parts_lower[-1] == "linux":
            score += 45
        if any(p in ("icons", "pixmaps", "hicolor", "scalable") for p in parts_lower):
            score += 20
        elif any(p in ("share", "assets", "resources") for p in parts_lower):
            score += 12
        if depth <= 1:
            score += 10

        scored.append((-score, depth, str(rel), path, dims))

    scored.sort()
    return [(item[3], item[4]) for item in scored]


def inspect_extracted_dir(
    archive_path: Path,
    extracted_dir: Path,
    strip_top_dir: Optional[str],
    name_override: Optional[str] = None,
    version_override: Optional[str] = None,
    category_override: Optional[str] = None,
) -> ArchiveAnalysis:
    """Analyze an extracted directory for executables, icons, and metadata."""
    slug, app_name, version = infer_name_and_version(archive_path)
    if name_override:
        app_name = name_override.strip()
        slug = sanitize_slug(app_name)
    if version_override:
        version = sanitize_deb_version(version_override)

    # Check if the tarball already ships a .desktop file
    bundled_desktop: Optional[DesktopMetadata] = None
    for df in sorted(extracted_dir.rglob("*.desktop")):
        parsed = parse_existing_desktop_file(df)
        if parsed and (bundled_desktop is None or not parsed.hidden):
            bundled_desktop = parsed
            if not parsed.hidden:
                break  # a visible menu entry beats a hidden one such as a URL handler
    if bundled_desktop and not name_override:
        app_name = bundled_desktop.name
        slug = sanitize_slug(bundled_desktop.name)

    executables = find_executables(extracted_dir, slug, bundled_desktop)
    icons = find_icons(extracted_dir, slug, bundled_desktop)

    meta = bundled_desktop or DesktopMetadata(
        name=app_name,
        comment=f"{app_name} (installed from {archive_path.name})",
        categories=suggest_category(app_name),
        terminal=False,
    )
    if name_override:
        meta.name = app_name
    if category_override:
        meta.categories = normalize_category(category_override)
    if not meta.comment:
        meta.comment = f"{meta.name} (installed from {archive_path.name})"

    total_bytes = sum(
        p.stat().st_size for p in extracted_dir.rglob("*") if p.is_file() and not p.is_symlink()
    )

    return ArchiveAnalysis(
        archive_path=archive_path,
        slug=slug,
        app_name=meta.name,
        version=version,
        strip_top_dir=strip_top_dir,
        executables=executables,
        recommended_exec=executables[0] if executables else None,
        icons=icons,
        recommended_icon=icons[0] if icons else None,
        desktop_meta=meta,
        total_bytes=total_bytes,
        is_source=looks_like_source(extracted_dir),
        category_chosen=bool(category_override),
    )


def render_desktop_entry(
    meta: DesktopMetadata,
    exec_command: str,
    icon_value: str,
    slug: str,
) -> str:
    """Generate a FreeDesktop .desktop entry string."""
    lines = [
        "[Desktop Entry]",
        "Version=1.0",
        "Type=Application",
        f"Name={meta.name}",
        f"Comment={meta.comment}",
        f"Exec={exec_command}",
        f"Icon={icon_value}",
        f"Terminal={'true' if meta.terminal else 'false'}",
        f"Categories={meta.categories}",
        f"StartupNotify={'false' if meta.terminal else 'true'}",
        f"StartupWMClass={meta.startup_wm_class or slug}",
    ]
    if meta.mime_type:
        lines.append(f"MimeType={meta.mime_type}")
    return "\n".join(lines) + "\n"


def render_wrapper_script(target_exec: str) -> str:
    """Generate a POSIX shell wrapper that forwards all CLI args safely."""
    quoted = shlex.quote(target_exec)
    return f"#!/bin/sh\nexec {quoted} \"$@\"\n"


def generate_fallback_svg_icon(app_name: str, dest_dir: Path, slug: str) -> Path:
    """Generate a clean rounded-badge SVG icon when an archive ships no icon."""
    words = [w for w in re.split(r"[\s_-]+", app_name.strip()) if w and w[0].isalnum()]
    if len(words) >= 2:
        initials = (words[0][0] + words[1][0]).upper()
    elif words:
        initials = words[0][:2].upper()
    else:
        initials = (slug[:2] or "AP").upper()

    palettes = [
        ("#2563eb", "#1d4ed8"),
        ("#0d9488", "#0f766e"),
        ("#7c3aed", "#5b21b6"),
        ("#db2777", "#be185d"),
        ("#ea580c", "#c2410c"),
        ("#16a34a", "#15803d"),
    ]
    c1, c2 = palettes[sum(ord(c) for c in slug) % len(palettes)]
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">\n'
        '  <defs>\n'
        '    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">\n'
        f'      <stop offset="0%" stop-color="{c1}"/>\n'
        f'      <stop offset="100%" stop-color="{c2}"/>\n'
        '    </linearGradient>\n'
        '  </defs>\n'
        '  <rect x="8" y="8" width="112" height="112" rx="24" fill="url(#bg)"/>\n'
        f'  <text x="64" y="78" text-anchor="middle" font-family="sans-serif" font-size="48" font-weight="bold" fill="#ffffff">{xml_escape(initials)}</text>\n'
        '</svg>\n'
    )
    out = dest_dir / f"{slug}-generated.svg"
    out.write_text(svg, encoding="utf-8")
    return out


def install_png_into_hicolor(
    icon_src: Path,
    dims: Optional[tuple[int, int]],
    hicolor_root: Path,
    slug: str,
) -> Path:
    """Install a PNG into standard hicolor directories, resizing >512px icons cleanly.

    Ubuntu/Debian's hicolor index.theme caps [512x512/apps] at MaxSize=512, so a
    1024x1024 or 1080x1080 PNG placed unmodified in 512x512/apps can fail to render.
    """
    try:
        from PIL import Image  # type: ignore

        with Image.open(icon_src) as img:
            rgba = img.convert("RGBA")
            w, h = rgba.size
            max_dim = max(w, h)
            if max_dim >= 512:
                target_sizes = (512, 256, 128)
            else:
                nearest = min(HICOLOR_STANDARD_SIZES, key=lambda s: abs(s - max_dim))
                target_sizes = (nearest,)

            primary_dest: Optional[Path] = None
            for sz in target_sizes:
                dest = hicolor_root / f"{sz}x{sz}" / "apps" / f"{slug}.png"
                dest.parent.mkdir(parents=True, exist_ok=True)
                if w == sz and h == sz:
                    rgba.save(dest, format="PNG")
                else:
                    canvas = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
                    resized = rgba.copy()
                    resized.thumbnail((sz, sz), Image.Resampling.LANCZOS)
                    ox = (sz - resized.width) // 2
                    oy = (sz - resized.height) // 2
                    canvas.paste(resized, (ox, oy), resized)
                    canvas.save(dest, format="PNG")
                os.chmod(dest, 0o644)
                if primary_dest is None or sz == 256:
                    primary_dest = dest
            assert primary_dest is not None
            return primary_dest
    except Exception:
        sub = icon_hicolor_subpath(icon_src, dims, slug)
        dest = hicolor_root / sub
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(icon_src, dest)
        os.chmod(dest, 0o644)
        return dest


def icon_hicolor_subpath(icon_path: Path, dims: Optional[tuple[int, int]], slug: str) -> Path:
    """Choose the appropriate hicolor relative subpath (e.g. scalable/apps/app.svg)."""
    ext = icon_path.suffix.lower()
    if ext == ".svg":
        return Path("scalable/apps") / f"{slug}.svg"
    if ext == ".png" and dims:
        size = max(dims)
        nearest = min(HICOLOR_STANDARD_SIZES, key=lambda s: abs(s - size))
        return Path(f"{nearest}x{nearest}/apps") / f"{slug}.png"
    if ext == ".png":
        return Path("128x128/apps") / f"{slug}.png"
    return Path(f"{slug}{ext}")


def validate_desktop_file(path: Path, env: DistroInfo) -> tuple[bool, str]:
    """Validate a .desktop file using desktop-file-validate if available."""
    if not env.has_desktop_validate:
        return True, "desktop-file-validate not installed; skipped"
    res = subprocess.run(
        ["desktop-file-validate", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode == 0:
        return True, "ok"
    return False, (res.stdout + "\n" + res.stderr).strip()


def make_valid_desktop_entry(
    analysis: ArchiveAnalysis,
    exec_command: str,
    icon_value: str,
    slug: str,
    env: DistroInfo,
) -> str:
    """Render the menu entry and check it before it is installed."""
    meta = analysis.desktop_meta
    with tempfile.TemporaryDirectory(prefix="install-on-linux-desktop-") as tmp:
        probe = Path(tmp) / f"{slug}.desktop"

        def check(candidate: DesktopMetadata) -> tuple[str, bool, str]:
            content = render_desktop_entry(candidate, exec_command, icon_value, slug)
            probe.write_text(content, encoding="utf-8")
            valid, msg = validate_desktop_file(probe, env)
            return content, valid, msg

        content, valid, msg = check(meta)
        if not valid and not analysis.category_chosen:
            # The app's own menu entry may use a category the standard doesn't know
            content, valid, _ = check(dataclasses.replace(meta, categories=suggest_category(meta.name)))
        if not valid:
            raise RuntimeError(f"Generated .desktop file failed validation: {msg}")
        return content


def refresh_desktop_caches(
    applications_dir: Path,
    icons_dir: Optional[Path],
    env: DistroInfo,
    home: Optional[Path] = None,
) -> None:
    """Refresh Start Menu / icon caches and clear stale KDE icon cache (best-effort)."""
    base_home = home or Path.home()
    kcache = base_home / ".cache" / "icon-cache.kcache"
    try:
        kcache.unlink(missing_ok=True)
    except OSError:
        pass
    cache_dir = base_home / ".cache"
    if cache_dir.is_dir():
        for sycoca in cache_dir.glob("ksycoca*"):
            try:
                sycoca.unlink(missing_ok=True)
            except OSError:
                pass
    if env.has_update_desktop_db and applications_dir.is_dir():
        subprocess.run(
            ["update-desktop-database", "-q", str(applications_dir)],
            capture_output=True,
            check=False,
        )
    if icons_dir and icons_dir.is_dir() and shutil.which("gtk-update-icon-cache"):
        subprocess.run(
            ["gtk-update-icon-cache", "-q", "-t", "-f", str(icons_dir)],
            capture_output=True,
            check=False,
        )
    if env.kbuildsycoca_cmd and (os.environ.get("DBUS_SESSION_BUS_ADDRESS") or os.environ.get("XDG_RUNTIME_DIR")):
        subprocess.run(
            [env.kbuildsycoca_cmd, "--noincremental"],
            capture_output=True,
            check=False,
        )


def _launches(desktop_file: Path, command: str) -> bool:
    """Return True if a .desktop file starts the given command (so it was made by this tool)."""
    if desktop_file.is_symlink() or not desktop_file.is_file():
        return False
    try:
        text = desktop_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return re.search(rf"^Exec=(?:.*[\s\"'])?{re.escape(command)}(?:[\s\"']|$)", text, re.MULTILINE) is not None


def desktop_shortcut_path(desktop_dir: Path, app_name: str, command: str) -> Path:
    """Choose the shortcut's filename, never one that belongs to something else."""
    safe_filename = re.sub(r'[\\/:*?"<>|]+', "-", app_name).strip() or "Application"
    number = 1
    while True:
        suffix = "" if number == 1 else f" ({number})"
        path = desktop_dir / f"{safe_filename}{suffix}.desktop"
        if not os.path.lexists(path) or _launches(path, command):
            return path
        number += 1


def create_desktop_shortcut(
    desktop_dir: Path,
    app_name: str,
    desktop_content: str,
    env: DistroInfo,
    command: str,
) -> Path:
    """Write a Windows-style shortcut onto ~/Desktop and mark it executable/trusted."""
    desktop_dir.mkdir(parents=True, exist_ok=True)
    shortcut_path = desktop_shortcut_path(desktop_dir, app_name, command)
    shortcut_path.write_text(desktop_content, encoding="utf-8")
    os.chmod(shortcut_path, 0o755)
    if env.has_gio and os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        subprocess.run(
            ["gio", "set", str(shortcut_path), "metadata::trusted", "true"],
            capture_output=True,
            check=False,
        )
    return shortcut_path


def _copy_tree_preserve(src_dir: Path, dst_dir: Path) -> None:
    """Copy extracted directory contents preserving symlinks and permissions."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        rel_root = Path(root).relative_to(src_dir)
        target_root = dst_dir / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            src_d = Path(root) / d
            dst_d = target_root / d
            if src_d.is_symlink():
                if dst_d.exists() or dst_d.is_symlink():
                    dst_d.unlink()
                os.symlink(os.readlink(src_d), dst_d)
            else:
                dst_d.mkdir(parents=True, exist_ok=True)
        for f in files:
            src_f = Path(root) / f
            dst_f = target_root / f
            if src_f.is_symlink():
                if dst_f.exists() or dst_f.is_symlink():
                    dst_f.unlink()
                os.symlink(os.readlink(src_f), dst_f)
            else:
                shutil.copy2(src_f, dst_f)


def is_managed_deb(package: str) -> bool:
    """Return True if an installed package was made by this tool."""
    if not SLUG_RE.fullmatch(package) or not shutil.which("dpkg-query"):
        return False
    res = subprocess.run(
        ["dpkg-query", "-W", "-f=${db:Status-Status}\t${X-InstallOnLinux}\n", package],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0 and "installed\ttrue" in res.stdout.splitlines()


def _deb_name_taken(slug: str) -> bool:
    """Return True if a package name belongs to Ubuntu/Debian or to other software on this PC."""
    for cmd in (["dpkg-query", "-W", "-f=${db:Status-Status}", slug], ["apt-cache", "show", slug]):
        if shutil.which(cmd[0]):
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if res.returncode == 0 and res.stdout.strip() not in ("", "not-installed"):
                return True
    return os.path.lexists(f"/opt/{slug}") or os.path.lexists(f"/usr/local/bin/{slug}")


def choose_deb_name(slug: str) -> str:
    """Return a package name that never replaces a package this tool did not make."""
    candidate = slug
    number = 1
    while not is_managed_deb(candidate) and _deb_name_taken(candidate):
        candidate = f"{slug}-local" if number == 1 else f"{slug}-local{number}"
        number += 1
    return candidate


def build_deb_package(
    extracted_dir: Path,
    analysis: ArchiveAnalysis,
    exec_path: Path,
    icon_choice: Optional[tuple[Path, Optional[tuple[int, int]]]],
    output_deb: Path,
    env: DistroInfo,
    pkg_arch: Optional[str] = None,
) -> Path:
    """Build a .deb package from an extracted application directory."""
    if not env.has_dpkg_deb:
        raise RuntimeError("dpkg-deb is not available on this system; use 'setup' mode instead.")

    slug = analysis.slug
    exec_rel = exec_path.relative_to(extracted_dir)
    if pkg_arch is None:
        pkg_arch = choose_package_arch(detect_app_arch(extracted_dir, exec_path, env.arch), env.arch)

    with tempfile.TemporaryDirectory(prefix="install-on-linux-deb-") as tmp:
        stage = Path(tmp) / f"{slug}_{analysis.version}_{pkg_arch}"
        debian_dir = stage / "DEBIAN"
        opt_app_dir = stage / "opt" / slug
        bin_dir = stage / "usr" / "local" / "bin"
        apps_dir = stage / "usr" / "share" / "applications"

        debian_dir.mkdir(parents=True, exist_ok=True)
        bin_dir.mkdir(parents=True, exist_ok=True)
        apps_dir.mkdir(parents=True, exist_ok=True)

        _copy_tree_preserve(extracted_dir, opt_app_dir)
        installed_exec = opt_app_dir / exec_rel
        # Files will belong to root, so everyone else needs to be able to read and start them
        for path in opt_app_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                os.chmod(path, 0o755 if path.stat().st_mode & 0o111 else 0o644)
        os.chmod(installed_exec, 0o755)

        wrapper_path = bin_dir / slug
        wrapper_path.write_text(render_wrapper_script(f"/opt/{slug}/{exec_rel.as_posix()}"), encoding="utf-8")
        os.chmod(wrapper_path, 0o755)

        icon_name_for_desktop = "application-x-executable"
        if icon_choice:
            icon_src, dims = icon_choice
            ext = icon_src.suffix.lower()
            hicolor_root = stage / "usr" / "share" / "icons" / "hicolor"
            if ext == ".svg":
                icon_dest = hicolor_root / icon_hicolor_subpath(icon_src, dims, slug)
                icon_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(icon_src, icon_dest)
                os.chmod(icon_dest, 0o644)
            elif ext == ".png":
                icon_dest = install_png_into_hicolor(icon_src, dims, hicolor_root, slug)
                pixmap_dest = stage / "usr" / "share" / "pixmaps" / f"{slug}.png"
                pixmap_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(icon_dest, pixmap_dest)
                os.chmod(pixmap_dest, 0o644)
            else:
                icon_dest = stage / "usr" / "share" / "pixmaps" / f"{slug}{ext}"
                icon_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(icon_src, icon_dest)
                os.chmod(icon_dest, 0o644)
            icon_name_for_desktop = slug

        desktop_content = make_valid_desktop_entry(
            analysis=analysis,
            exec_command=build_exec_command(f"/usr/local/bin/{slug}", analysis.desktop_meta, exec_path),
            icon_value=icon_name_for_desktop,
            slug=slug,
            env=env,
        )
        desktop_file = apps_dir / f"{slug}.desktop"
        desktop_file.write_text(desktop_content, encoding="utf-8")
        os.chmod(desktop_file, 0o644)

        installed_kb = max(1, (analysis.total_bytes + 1023) // 1024)
        summary = analysis.desktop_meta.comment.replace("\n", " ").strip() or f"{analysis.app_name} packaged by install-on-linux"
        control_text = (
            f"Package: {slug}\n"
            f"Version: {analysis.version}\n"
            f"Section: utils\n"
            f"Priority: optional\n"
            f"Architecture: {pkg_arch}\n"
            f"Maintainer: install-on-linux <install-on-linux@localhost>\n"
            f"Installed-Size: {installed_kb}\n"
            f"X-InstallOnLinux: true\n"
            f"Description: {summary}\n"
            f" Packaged from {analysis.archive_path.name} by install-on-linux.\n"
        )
        control_path = debian_dir / "control"
        control_path.write_text(control_text, encoding="utf-8")
        os.chmod(control_path, 0o644)

        postinst = (
            "#!/bin/sh\n"
            "set -e\n"
            "if command -v update-desktop-database >/dev/null 2>&1; then\n"
            "  update-desktop-database -q /usr/share/applications || true\n"
            "fi\n"
            "if command -v gtk-update-icon-cache >/dev/null 2>&1; then\n"
            "  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true\n"
            "fi\n"
        )
        postrm = postinst
        for script_name, body in (("postinst", postinst), ("postrm", postrm)):
            sp = debian_dir / script_name
            sp.write_text(body, encoding="utf-8")
            os.chmod(sp, 0o755)

        os.chmod(stage, 0o755)
        os.chmod(debian_dir, 0o755)
        for root_dir, dirs, _files in os.walk(stage):
            if not Path(root_dir).is_symlink():
                os.chmod(root_dir, 0o755)
            for d in dirs:
                dp = Path(root_dir) / d
                if not dp.is_symlink():
                    os.chmod(dp, 0o755)

        output_deb.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(
            ["dpkg-deb", "--build", "--root-owner-group", str(stage), str(output_deb)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"dpkg-deb failed:\n{res.stderr.strip() or res.stdout.strip()}")

    return output_deb


def install_deb_package(
    deb_path: Path,
    analysis: ArchiveAnalysis,
    env: DistroInfo,
    create_desktop: bool = True,
    use_pkexec: bool = False,
) -> Optional[Path]:
    """Install a built .deb using apt/dpkg and optionally create a Desktop shortcut."""
    abs_deb = deb_path.resolve()
    if os.geteuid() == 0:
        prefix: list[str] = []
    elif use_pkexec and env.has_pkexec:
        prefix = ["pkexec"]
    elif env.has_sudo:
        prefix = ["sudo"]
    else:
        raise RuntimeError("Root privileges (sudo or pkexec) are required to install a .deb package.")

    if env.has_apt:
        cmd = [*prefix, "apt-get", "install", "-y", "--allow-downgrades", str(abs_deb)]
    else:
        cmd = [*prefix, "dpkg", "-i", str(abs_deb)]

    res = subprocess.run(cmd, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Package installation command failed with exit code {res.returncode}.")

    refresh_desktop_caches(Path("/usr/share/applications"), Path("/usr/share/icons/hicolor"), env)

    if create_desktop:
        desktop_src = Path(f"/usr/share/applications/{analysis.slug}.desktop")
        if desktop_src.is_file():
            content = desktop_src.read_text(encoding="utf-8")
        else:
            content = render_desktop_entry(
                meta=analysis.desktop_meta,
                exec_command=f"/usr/local/bin/{analysis.slug} %U",
                icon_value=analysis.slug,
                slug=analysis.slug,
            )
        return create_desktop_shortcut(
            env.desktop_dir, analysis.app_name, content, env, command=f"/usr/local/bin/{analysis.slug}"
        )
    return None


def _remove_path(path: Path) -> None:
    """Delete a file, link or folder. A link's target is never touched."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


class _FileTransaction:
    """Moves replaced files aside, so a failed install can put everything back."""

    def __init__(self, work_dir: Path) -> None:
        work_dir.mkdir(parents=True, exist_ok=True)
        self._backup_dir = Path(tempfile.mkdtemp(prefix=".backup-", dir=work_dir))
        self._entries: dict[Path, Optional[Path]] = {}

    def clear(self, path: Path) -> None:
        """Make way for a new file at path."""
        if path in self._entries:
            return
        backup: Optional[Path] = None
        if os.path.lexists(path):
            backup = self._backup_dir / str(len(self._entries))
            shutil.move(str(path), str(backup))
        self._entries[path] = backup

    def rollback(self) -> None:
        for path, backup in reversed(list(self._entries.items())):
            _remove_path(path)
            if backup is not None:
                shutil.move(str(backup), str(path))
        shutil.rmtree(self._backup_dir, ignore_errors=True)

    def commit(self) -> None:
        shutil.rmtree(self._backup_dir, ignore_errors=True)


def _user_icon_files(home: Path, slug: str) -> list[Path]:
    """List the icons installed for an app in ~/.local/share."""
    share = home / ".local" / "share"
    found = [*(share / "icons" / "hicolor").glob(f"*/apps/{slug}.*"), *(share / "pixmaps").glob(f"{slug}.*")]
    return sorted(p for p in found if p.stem == slug)


def _is_own_wrapper(wrapper: Path, opt_dir: Path) -> bool:
    """Return True if a launcher in ~/.local/bin was written by this tool for opt_dir."""
    if wrapper.is_symlink() or not wrapper.is_file():
        return False
    try:
        text = wrapper.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return text.startswith("#!/bin/sh\nexec ") and f"{opt_dir}/" in text


def _read_manifest(path: Path) -> Optional[dict]:
    """Read an install record: None if there is none, {} if it is unreadable."""
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _check_setup_conflicts(home: Path, slug: str, manifest: Optional[dict]) -> None:
    """Refuse to replace files that this tool did not install."""
    opt_dir = home / ".local" / "opt" / slug
    wrapper = home / ".local" / "bin" / slug
    start_menu = home / ".local" / "share" / "applications" / f"{slug}.desktop"
    own_wrapper = _is_own_wrapper(wrapper, opt_dir)

    conflicts: list[Path] = []
    if os.path.lexists(wrapper) and not own_wrapper:
        conflicts.append(wrapper)
    if manifest is None and not own_wrapper:
        if os.path.lexists(opt_dir):
            conflicts.append(opt_dir)
        if os.path.lexists(start_menu) and not _launches(start_menu, str(wrapper)):
            conflicts.append(start_menu)
        conflicts.extend(_user_icon_files(home, slug))
    if conflicts:
        listing = "\n".join(f"  {p}" for p in conflicts)
        raise RuntimeError(
            f"These already exist and were not installed by Install on Linux:\n{listing}\n"
            "Nothing was changed. Install the app under another name (--name \"Other Name\")."
        )


def install_direct_setup(
    extracted_dir: Path,
    analysis: ArchiveAnalysis,
    exec_path: Path,
    icon_choice: Optional[tuple[Path, Optional[tuple[int, int]]]],
    env: DistroInfo,
    home: Optional[Path] = None,
    create_start_menu: bool = True,
    create_desktop: bool = True,
) -> dict[str, str]:
    """Install the app directly into ~/.local (no root required) with Start Menu & Desktop icons."""
    base_home = home or Path.home()
    slug = analysis.slug
    exec_rel = exec_path.relative_to(extracted_dir)

    opt_dir = base_home / ".local" / "opt" / slug
    bin_dir = base_home / ".local" / "bin"
    apps_dir = base_home / ".local" / "share" / "applications"
    icons_base = base_home / ".local" / "share" / "icons" / "hicolor"
    pixmaps_dir = base_home / ".local" / "share" / "pixmaps"
    manifest_dir = base_home / ".local" / "share" / "install-on-linux" / "manifests"

    manifest_path = manifest_dir / f"{slug}.json"
    wrapper_path = bin_dir / slug
    installed_exec = opt_dir / exec_rel
    old_manifest = _read_manifest(manifest_path)
    _check_setup_conflicts(base_home, slug, old_manifest)

    icon_dest_path: Optional[Path] = None
    start_menu_path: Optional[Path] = None
    desktop_shortcut_file: Optional[Path] = None

    txn = _FileTransaction(manifest_dir.parent)
    try:
        # Move the previous version aside
        old_shortcut = (old_manifest or {}).get("desktop_shortcut")
        if old_shortcut and _launches(Path(old_shortcut), str(wrapper_path)):
            txn.clear(Path(old_shortcut))
        for old_path in (opt_dir, wrapper_path, manifest_path, apps_dir / f"{slug}.desktop"):
            txn.clear(old_path)
        for old_icon in _user_icon_files(base_home, slug):
            txn.clear(old_icon)

        _copy_tree_preserve(extracted_dir, opt_dir)
        os.chmod(installed_exec, installed_exec.stat().st_mode | 0o755)

        bin_dir.mkdir(parents=True, exist_ok=True)
        wrapper_path.write_text(render_wrapper_script(str(installed_exec)), encoding="utf-8")
        os.chmod(wrapper_path, 0o755)

        icon_value = "application-x-executable"
        if icon_choice:
            icon_src, dims = icon_choice
            ext = icon_src.suffix.lower()
            if ext == ".png":
                for size in HICOLOR_STANDARD_SIZES:
                    txn.clear(icons_base / f"{size}x{size}" / "apps" / f"{slug}.png")
                icon_dest_path = install_png_into_hicolor(icon_src, dims, icons_base, slug)
            else:
                if ext == ".svg":
                    icon_dest_path = icons_base / icon_hicolor_subpath(icon_src, dims, slug)
                else:
                    icon_dest_path = pixmaps_dir / f"{slug}{ext}"
                txn.clear(icon_dest_path)
                icon_dest_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(icon_src, icon_dest_path)
                os.chmod(icon_dest_path, 0o644)
            icon_value = str(icon_dest_path)

        desktop_content = make_valid_desktop_entry(
            analysis=analysis,
            exec_command=build_exec_command(str(wrapper_path), analysis.desktop_meta, exec_path),
            icon_value=icon_value,
            slug=slug,
            env=env,
        )

        if create_start_menu:
            apps_dir.mkdir(parents=True, exist_ok=True)
            start_menu_path = apps_dir / f"{slug}.desktop"
            start_menu_path.write_text(desktop_content, encoding="utf-8")
            os.chmod(start_menu_path, 0o644)

        if create_desktop:
            desktop_dir = detect_desktop_dir(home=home)
            txn.clear(desktop_shortcut_path(desktop_dir, analysis.app_name, str(wrapper_path)))
            desktop_shortcut_file = create_desktop_shortcut(
                desktop_dir, analysis.app_name, desktop_content, env, command=str(wrapper_path)
            )

        manifest_dir.mkdir(parents=True, exist_ok=True)
        manifest = {
            "slug": slug,
            "app_name": analysis.app_name,
            "version": analysis.version,
            "archive": str(analysis.archive_path),
            "opt_dir": str(opt_dir),
            "wrapper": str(wrapper_path),
            "icon": str(icon_dest_path) if icon_dest_path else None,
            "start_menu": str(start_menu_path) if start_menu_path else None,
            "desktop_shortcut": str(desktop_shortcut_file) if desktop_shortcut_file else None,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    except BaseException:
        txn.rollback()
        raise
    txn.commit()

    refresh_desktop_caches(apps_dir, icons_base, env, home=home)

    return {
        "mode": "setup",
        "slug": slug,
        "app_name": analysis.app_name,
        "opt_dir": str(opt_dir),
        "bin": str(wrapper_path),
        "icon": str(icon_dest_path) if icon_dest_path else "",
        "start_menu": str(start_menu_path) if start_menu_path else "",
        "desktop_shortcut": str(desktop_shortcut_file) if desktop_shortcut_file else "",
        "manifest": str(manifest_path),
    }


def list_installed_apps(home: Optional[Path] = None) -> list[dict[str, str]]:
    """List applications installed via install-on-linux (direct setup & tagged .debs)."""
    base_home = home or Path.home()
    results: list[dict[str, str]] = []
    manifest_dir = base_home / ".local" / "share" / "install-on-linux" / "manifests"
    if manifest_dir.is_dir():
        for mf in sorted(manifest_dir.glob("*.json")):
            try:
                data = json.loads(mf.read_text(encoding="utf-8"))
                results.append(
                    {
                        "slug": data.get("slug", mf.stem),
                        "app_name": data.get("app_name", mf.stem),
                        "version": data.get("version", "?"),
                        "type": "setup (user)",
                        "location": data.get("opt_dir", ""),
                    }
                )
            except Exception:
                continue

    if home is None and shutil.which("dpkg-query"):
        res = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\t${X-InstallOnLinux}\n"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) >= 4 and parts[3].strip() == "true" and "installed" in parts[2]:
                    results.append(
                        {
                            "slug": parts[0],
                            "app_name": parts[0],
                            "version": parts[1],
                            "type": "deb (system)",
                            "location": f"/opt/{parts[0]}",
                        }
                    )
    return results


def uninstall_app(slug: str, env: DistroInfo, home: Optional[Path] = None, use_pkexec: bool = False) -> bool:
    """Uninstall an install-on-linux-managed application (setup manifest or .deb package)."""
    if not SLUG_RE.fullmatch(slug):
        return False
    base_home = home or Path.home()
    manifest_path = base_home / ".local" / "share" / "install-on-linux" / "manifests" / f"{slug}.json"
    data = _read_manifest(manifest_path)
    if data is not None:
        opt_dir = base_home / ".local" / "opt" / slug
        wrapper = base_home / ".local" / "bin" / slug
        # Files the user has since replaced with their own are left alone
        shortcuts = [base_home / ".local" / "share" / "applications" / f"{slug}.desktop"]
        if data.get("desktop_shortcut"):
            shortcuts.append(Path(data["desktop_shortcut"]))
        for shortcut in shortcuts:
            if _launches(shortcut, str(wrapper)):
                shortcut.unlink()
        for icon in _user_icon_files(base_home, slug):
            icon.unlink(missing_ok=True)
        if _is_own_wrapper(wrapper, opt_dir):
            wrapper.unlink()
        _remove_path(opt_dir)
        manifest_path.unlink()
        refresh_desktop_caches(
            base_home / ".local" / "share" / "applications",
            base_home / ".local" / "share" / "icons" / "hicolor",
            env,
            home=home,
        )
        return True

    if home is None and env.has_apt:
        if not is_managed_deb(slug):
            raise RuntimeError(
                f"'{slug}' was not installed by Install on Linux, so it was left alone. "
                "Run 'install-on-linux list' to see the apps it can remove."
            )
        if os.geteuid() == 0:
            prefix: list[str] = []
        elif use_pkexec and env.has_pkexec:
            prefix = ["pkexec"]
        elif env.has_sudo:
            prefix = ["sudo"]
        else:
            raise RuntimeError("Root privileges required to uninstall .deb package.")
        res = subprocess.run([*prefix, "apt-get", "remove", "-y", slug], check=False)
        if res.returncode == 0:
            if env.desktop_dir.is_dir():
                for df in env.desktop_dir.glob("*.desktop"):
                    if _launches(df, f"/usr/local/bin/{slug}"):
                        df.unlink(missing_ok=True)
            refresh_desktop_caches(
                Path("/usr/share/applications"),
                Path("/usr/share/icons/hicolor"),
                env,
                home=home,
            )
            return True
        return False

    return False


def cmd_detect(env: DistroInfo) -> int:
    """Print detected distro and environment capabilities."""
    supported = ", ".join(
        f"{t} (default)" if t == env.default_type else t for t in env.supported_types
    )
    print(f"Distro        : {env.pretty_name} (id={env.id}, family={env.family})")
    print(f"Native format : {env.native_pkg_format}")
    print(f"Supported     : {supported}")
    print(f"Architecture  : {env.arch}")
    print(f"Desktop       : {env.desktop} ({'KDE/Kubuntu detected' if env.is_kde else 'non-KDE'})")
    print(f"Desktop dir   : {env.desktop_dir}")
    print(f"dpkg-deb      : {'yes' if env.has_dpkg_deb else 'no'}")
    print(f"apt           : {'yes' if env.has_apt else 'no'}")
    print(f"desktop-valid : {'yes' if env.has_desktop_validate else 'no'}")
    if env.default_type == "deb":
        print("Default mode  : deb (Ubuntu/Debian supports .deb — automatically builds .deb unless --type setup is given)")
    else:
        print(f"Default mode  : setup (Distro native format is '{env.native_pkg_format}' — uses portable Start Menu + Desktop setup)")
    return 0


def run_install_or_convert(
    archive_path: Path,
    mode: str,
    install_deb: bool,
    output_deb: Optional[Path],
    name_override: Optional[str],
    version_override: Optional[str],
    exec_override: Optional[str],
    icon_override: Optional[str],
    create_start_menu: bool,
    create_desktop: bool,
    use_pkexec: bool = False,
    category_override: Optional[str] = None,
) -> dict[str, str]:
    """High-level orchestration used by both CLI and GUI."""
    if not archive_path.is_file():
        raise FileNotFoundError(f"Archive not found: {archive_path}")

    env = detect_environment()

    chosen_mode = mode
    if chosen_mode == "auto":
        chosen_mode = env.default_type

    with tempfile.TemporaryDirectory(prefix="install-on-linux-work-") as tmp:
        extracted = Path(tmp) / "extracted"
        strip_dir = safe_extract_archive(archive_path, extracted)
        analysis = inspect_extracted_dir(
            archive_path=archive_path,
            extracted_dir=extracted,
            strip_top_dir=strip_dir,
            name_override=name_override,
            version_override=version_override,
            category_override=category_override,
        )

        if analysis.is_source and not exec_override:
            raise RuntimeError(
                "This archive looks like source code, not a ready-to-run app. It has to be compiled first. "
                "Look for a Linux download on the app's website, or re-run with "
                "--exec <relative/path/inside/tarball> if it does contain a program."
            )

        if exec_override:
            cand = extracted / exec_override
            if not cand.is_file():
                raise FileNotFoundError(f"Specified executable not found in archive: {exec_override}")
            exec_path = cand
        elif analysis.recommended_exec:
            exec_path = analysis.recommended_exec
        else:
            raise RuntimeError(
                "Could not auto-detect a main executable inside the archive. "
                "Re-run with --exec <relative/path/inside/tarball>."
            )

        app_arch = detect_app_arch(extracted, exec_path, env.arch)
        runnable = can_run_arch(app_arch, env.arch)
        if not runnable and (chosen_mode == "setup" or install_deb):
            raise RuntimeError(
                f"This app is built for {app_arch} computers, but this one is {env.arch}. "
                f"Download the {env.arch} version instead."
            )
        notes: list[str] = []
        if not runnable:
            notes.append(f"built for {app_arch}, so it can't be installed on this {env.arch} computer")

        if icon_override:
            archive_ic = extracted / icon_override
            external_ic = Path(icon_override).expanduser()
            if archive_ic.is_file():
                ic_path = archive_ic
            elif external_ic.is_file():
                ic_path = external_ic
            else:
                raise FileNotFoundError(
                    f"Specified icon not found in archive or on disk: {icon_override}"
                )
            dims = _read_png_dimensions(ic_path) if ic_path.suffix.lower() == ".png" else None
            icon_choice: Optional[tuple[Path, Optional[tuple[int, int]]]] = (ic_path, dims)
        elif analysis.recommended_icon:
            icon_choice = analysis.recommended_icon
        else:
            generated_svg = generate_fallback_svg_icon(analysis.app_name, Path(tmp), analysis.slug)
            icon_choice = (generated_svg, None)

        if icon_choice:
            if icon_choice[0].is_relative_to(extracted):
                icon_label = str(icon_choice[0].relative_to(extracted))
            elif icon_choice[0].parent == Path(tmp):
                icon_label = f"(auto-generated {icon_choice[0].name})"
            else:
                icon_label = str(icon_choice[0])
        else:
            icon_label = ""

        if chosen_mode == "deb":
            pkg_name = choose_deb_name(analysis.slug)
            if pkg_name != analysis.slug:
                notes.append(f"'{analysis.slug}' is already used by other software, so this is '{pkg_name}'")
                if not analysis.desktop_meta.startup_wm_class:
                    analysis.desktop_meta.startup_wm_class = analysis.slug
                analysis.slug = pkg_name
            pkg_arch = choose_package_arch(app_arch, env.arch)
            deb_dest = output_deb or (archive_path.parent / f"{analysis.slug}_{analysis.version}_{pkg_arch}.deb")
            built = build_deb_package(
                extracted_dir=extracted,
                analysis=analysis,
                exec_path=exec_path,
                icon_choice=icon_choice,
                output_deb=deb_dest,
                env=env,
                pkg_arch=pkg_arch,
            )
            result = {
                "mode": "deb",
                "slug": analysis.slug,
                "app_name": analysis.app_name,
                "version": analysis.version,
                "deb_path": str(built),
                "exec_rel": str(exec_path.relative_to(extracted)),
                "icon": icon_label,
                "desktop_shortcut": "",
                "note": "; ".join(notes),
            }
            if install_deb:
                shortcut = install_deb_package(
                    deb_path=built,
                    analysis=analysis,
                    env=env,
                    create_desktop=create_desktop,
                    use_pkexec=use_pkexec,
                )
                if shortcut:
                    result["desktop_shortcut"] = str(shortcut)
            return result

        return install_direct_setup(
            extracted_dir=extracted,
            analysis=analysis,
            exec_path=exec_path,
            icon_choice=icon_choice,
            env=env,
            create_start_menu=create_start_menu,
            create_desktop=create_desktop,
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="install-on-linux",
        description=(
            "Convert .tar.gz archives to .deb by default on Ubuntu/Debian, "
            "or set them up directly with Start Menu & Desktop icons."
        ),
        epilog=(
            "Examples:\n"
            "  install-on-linux app.tar.gz                 # Auto-detect distro -> creates .deb on Ubuntu/Debian\n"
            "  install-on-linux app.tar.gz -i              # Create .deb, install it, and add Desktop icon\n"
            "  install-on-linux app.tar.gz --type setup    # Force direct user setup (Start Menu + Desktop icon)\n"
            "  install-on-linux detect                     # Show detected distro and packaging support\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("detect", help="Detect current Linux distro, KDE Plasma environment, and packaging tools.")
    sub.add_parser("list", help="List applications installed via install-on-linux.")

    p_un = sub.add_parser("uninstall", help="Uninstall an install-on-linux-managed application.")
    p_un.add_argument("slug", help="Package / app slug (see 'install-on-linux list').")

    def add_archive_flags(p: argparse.ArgumentParser) -> None:
        p.add_argument("archive", type=Path, help="Path to .tar.gz / .tgz / .tar.xz / .tar.bz2 / .tar.zst")
        p.add_argument("--name", help="Override application display name (e.g. 'My App').")
        p.add_argument("--version", help="Override version string (e.g. '1.2.3').")
        p.add_argument("--exec", dest="exec_rel", help="Relative path to main executable inside the archive.")
        p.add_argument("--icon", dest="icon_rel", help="Icon path inside the archive or a local .png/.svg file on disk.")
        p.add_argument(
            "--category",
            help="Start Menu folder (e.g. Development, Utilities, Internet, Graphics, Office, Games, System).",
        )
        p.add_argument("--no-desktop", action="store_true", help="Do not create a Desktop shortcut.")
        p.add_argument("--no-menu", action="store_true", help="Do not create a Start Menu entry (setup mode).")

    p_deb = sub.add_parser("deb", help="Convert archive into a .deb package (and optionally install it).")
    add_archive_flags(p_deb)
    p_deb.add_argument("-o", "--output", type=Path, help="Output .deb file path.")
    p_deb.add_argument("-i", "--install", action="store_true", help="Also install the .deb and create Desktop shortcut.")

    p_setup = sub.add_parser("setup", help="Directly set up archive in ~/.local with Start Menu & Desktop icons (no root).")
    add_archive_flags(p_setup)

    p_auto = sub.add_parser(
        "auto",
        help="Default mode: create .deb on Ubuntu/Debian (or setup on non-Debian) unless --type is specified.",
    )
    add_archive_flags(p_auto)
    p_auto.add_argument(
        "-t",
        "--type",
        "--mode",
        dest="pkg_type",
        choices=["auto", "deb", "setup"],
        default="auto",
        help="Explicitly override output/install type (default: auto -> deb on Ubuntu/Debian).",
    )
    p_auto.add_argument("-o", "--output", type=Path, help="Output .deb file path (when creating a .deb).")
    p_auto.add_argument("-i", "--install", action="store_true", help="Also install the generated .deb and add Desktop icon.")

    p_insp = sub.add_parser("inspect", help="Inspect an archive and show auto-detected name, executable, and icon.")
    p_insp.add_argument("archive", type=Path, help="Path to archive.")

    return parser


_SUBCOMMANDS = {"detect", "list", "uninstall", "deb", "setup", "auto", "inspect"}


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Allow direct invocation: `install-on-linux myapp.tar.gz [--type setup] [-i]` without typing `auto`
    # Options may also come first: `install-on-linux --type setup myapp.tar.gz`
    if raw_argv and raw_argv[0] not in _SUBCOMMANDS | {"-h", "--help"}:
        raw_argv = ["auto", *raw_argv]

    parser = build_arg_parser()
    args = parser.parse_args(raw_argv)

    try:
        return _run_command(parser, args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def _run_command(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    """Run the chosen subcommand."""
    if not args.command:
        parser.print_help()
        return 0

    env = detect_environment()

    if args.command == "detect":
        return cmd_detect(env)

    if args.command == "list":
        apps = list_installed_apps()
        if not apps:
            print("No applications installed by install-on-linux yet.")
            return 0
        for item in apps:
            print(f"{item['slug']:24} {item['version']:12} {item['type']:14} {item['location']}")
        return 0

    if args.command == "uninstall":
        ok = uninstall_app(args.slug, env)
        if ok:
            print(f"Uninstalled '{args.slug}'.")
            return 0
        print(f"Could not find or uninstall '{args.slug}'.", file=sys.stderr)
        return 1

    if args.command == "inspect":
        if not args.archive.is_file():
            print(f"Archive not found: {args.archive}", file=sys.stderr)
            return 1
        with tempfile.TemporaryDirectory(prefix="install-on-linux-inspect-") as tmp:
            extracted = Path(tmp) / "extracted"
            strip_dir = safe_extract_archive(args.archive, extracted)
            info = inspect_extracted_dir(args.archive, extracted, strip_dir)
            print(f"Archive          : {info.archive_path.name}")
            print(f"App Name / Slug  : {info.app_name} ({info.slug})")
            print(f"Version          : {info.version}")
            print(f"Stripped root    : {info.strip_top_dir or '(none)'}")
            print(f"Main executable  : {info.recommended_exec.relative_to(extracted) if info.recommended_exec else '(not found)'}")
            if info.recommended_icon:
                ic_p, dims = info.recommended_icon
                dim_s = f" {dims[0]}x{dims[1]}" if dims else ""
                print(f"Main icon        : {ic_p.relative_to(extracted)}{dim_s}")
            else:
                print("Main icon        : (not found)")
            if info.is_source:
                print("Note             : looks like source code that has to be compiled first")
            if len(info.executables) > 1:
                print("Other executables:")
                for ex in info.executables[1:6]:
                    print(f"  - {ex.relative_to(extracted)}")
            if len(info.icons) > 1:
                print("Other icons:")
                for ic_p, dims in info.icons[1:6]:
                    dim_s = f" {dims[0]}x{dims[1]}" if dims else ""
                    print(f"  - {ic_p.relative_to(extracted)}{dim_s}")
        return 0

    if args.command == "deb":
        res = run_install_or_convert(
            archive_path=args.archive,
            mode="deb",
            install_deb=args.install,
            output_deb=args.output,
            name_override=args.name,
            version_override=args.version,
            exec_override=args.exec_rel,
            icon_override=args.icon_rel,
            create_start_menu=not args.no_menu,
            create_desktop=not args.no_desktop,
            category_override=args.category,
        )
    elif args.command == "setup":
        res = run_install_or_convert(
            archive_path=args.archive,
            mode="setup",
            install_deb=False,
            output_deb=None,
            name_override=args.name,
            version_override=args.version,
            exec_override=args.exec_rel,
            icon_override=args.icon_rel,
            create_start_menu=not args.no_menu,
            create_desktop=not args.no_desktop,
            category_override=args.category,
        )
    else:  # auto (default)
        res = run_install_or_convert(
            archive_path=args.archive,
            mode=args.pkg_type,
            install_deb=args.install,
            output_deb=args.output,
            name_override=args.name,
            version_override=args.version,
            exec_override=args.exec_rel,
            icon_override=args.icon_rel,
            create_start_menu=not args.no_menu,
            create_desktop=not args.no_desktop,
            category_override=args.category,
        )

    print(f"Done! Distro: {env.pretty_name} | Type: {res['mode']}")
    for k, v in res.items():
        if v and k != "mode":
            print(f"  {k:16}: {v}")
    if res["mode"] == "deb" and not res.get("desktop_shortcut") and not getattr(args, "install", False):
        print(f"\nTip: Install the package & add Desktop icon with:\n  install-on-linux {args.archive} -i\n  # or: sudo apt install {res['deb_path']}")
    if res["mode"] == "setup":
        local_bin = str(Path.home() / ".local" / "bin")
        path_parts = os.environ.get("PATH", "").split(os.pathsep)
        if local_bin not in path_parts:
            print(f"\nNote: Add {local_bin} to PATH in ~/.bashrc to launch '{res['slug']}' from any terminal.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
