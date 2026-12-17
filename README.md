# Install on Linux (`install-on-linux`)

Convert `.tar.gz` (and `.tgz`, `.tar.xz`, `.tar.bz2`, `.tar.zst`) application archives into `.deb` packages **or** install them directly with **Start Menu** (KDE Kickoff) and **Desktop** icons — built for **Kubuntu**.

## Features

- **Distro & Format Detection (`install-on-linux detect`)**: Reads `/etc/os-release`, architecture, `dpkg-deb`/`apt`/`rpm`/`pacman`, and KDE Plasma environment (`XDG_CURRENT_DESKTOP`, `~/Desktop`). Defaults to **`.deb`** automatically on Ubuntu/Kubuntu/Debian unless overridden with `--type`.
- **Convert to `.deb` (`install-on-linux <file.tar.gz>`)**:
  - Auto-extracts safely (rejects path traversal and escaping symlinks) and strips single root folders.
  - Auto-detects the main executable and best icon (`.svg` or highest-res `.png`, reuses any `.desktop` inside the archive, lets you pass `--icon /path/to/icon.png`, or generates a clean SVG badge icon if none exists).
  - Builds a valid `.deb` package (`/opt/<app>`, `/usr/local/bin/<app>`, `/usr/share/icons/hicolor/...`, `/usr/share/applications/<app>.desktop`) and validates the `.desktop` entry with `desktop-file-validate`.
  - Add `--install` (`-i`) to install via `apt-get` and place a clickable Desktop shortcut in `~/Desktop`.
- **Direct Setup Mode (`install-on-linux <file.tar.gz> --type setup`)**:
  - Works on **any** Linux distro (and on Kubuntu without `sudo`/passwords).
  - Installs into `~/.local/opt/<app>`, links `~/.local/bin/<app>`, adds the Start Menu entry in `~/.local/share/applications/`, and creates a Windows-style shortcut in `~/Desktop/`.
  - Tracks installed files in `~/.local/share/install-on-linux/manifests/` so `install-on-linux uninstall <slug>` removes everything cleanly.
  - If any step fails, the previous version is put back.
- **Kubuntu / KDE Dolphin Integration**:
  - Run `./install.sh` to add a **right-click context menu** in Dolphin (**Install on Linux** → *Convert to .deb & Install*, *Convert Archive to .deb Package*, or *Quick User Setup*) powered by `kdialog`.

## Safety

- **Uninstall only touches its own apps.** Packages that came from anywhere else are refused.
- **Setup mode never replaces files it did not install.** If `~/.local/opt/<app>` or `~/.local/bin/<app>` already belongs to something else, it stops and changes nothing.
- **Package names never clash with system packages.** If the name is already taken, the package is called `<app>-local` instead.
- **Wrong processor type:** an app built for another type (such as ARM on an Intel/AMD PC) is not installed. You can still build its `.deb`, which is labelled with the right type.
- **Source code archives** are refused, because they have to be compiled first. Use `--exec <path>` if the archive does contain a ready-to-run program.

## Quick Start

```bash
# Install CLI + KDE GUI wizard + Dolphin right-click menu
./install.sh

# Default behavior: detects distro -> automatically creates .deb on Ubuntu/Kubuntu
install-on-linux ~/Downloads/myapp-1.2.3-linux-x86_64.tar.gz

# Create .deb AND install it (+ Start Menu & Desktop icon)
install-on-linux ~/Downloads/myapp-1.2.3-linux-x86_64.tar.gz -i

# Put the app into a specific Start Menu folder (Development, Internet, Graphics, Office, Games, System, Utilities)
install-on-linux ~/Downloads/myapp-1.2.3-linux-x86_64.tar.gz -i --category Development

# Override type explicitly (e.g. direct user setup without .deb / no sudo)
install-on-linux ~/Downloads/myapp-1.2.3-linux-x86_64.tar.gz --type setup

# Check detected distro and supported formats
install-on-linux detect

# Preview what will be detected inside an archive
install-on-linux inspect ~/Downloads/myapp-1.2.3-linux-x86_64.tar.gz

# List or uninstall apps managed by install-on-linux
install-on-linux list
install-on-linux uninstall myapp
```

`.tar.zst` archives need the `zstd` command (`sudo apt install zstd`).

## Tests

```bash
python3 tests/test_install_on_linux.py
```
