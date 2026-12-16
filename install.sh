#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
KIO_SERVICEMENU_DIR="${HOME}/.local/share/kio/servicemenus"
APPS_DIR="${HOME}/.local/share/applications"

mkdir -p "${BIN_DIR}" "${KIO_SERVICEMENU_DIR}" "${APPS_DIR}"

chmod +x "${SCRIPT_DIR}/install_on_linux.py" "${SCRIPT_DIR}/install_on_linux_gui.py"

ln -sf "${SCRIPT_DIR}/install_on_linux.py" "${BIN_DIR}/install-on-linux"
ln -sf "${SCRIPT_DIR}/install_on_linux_gui.py" "${BIN_DIR}/install-on-linux-gui"

sed "s|Exec=install-on-linux-gui|Exec=${BIN_DIR}/install-on-linux-gui|g" \
  "${SCRIPT_DIR}/kde/install-on-linux-servicemenu.desktop" \
  > "${KIO_SERVICEMENU_DIR}/install-on-linux-servicemenu.desktop"
chmod +x "${KIO_SERVICEMENU_DIR}/install-on-linux-servicemenu.desktop"

cat > "${APPS_DIR}/install-on-linux-gui.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=Install on Linux
Comment=Convert .tar.gz archives to .deb or install with Start Menu & Desktop icons
Exec=${BIN_DIR}/install-on-linux-gui %f
Icon=system-software-install
Terminal=false
Categories=System;Utility;
MimeType=application/x-compressed-tar;application/x-xz-compressed-tar;application/x-bzip-compressed-tar;
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q "${APPS_DIR}" || true
fi

echo "Installed:"
echo "  CLI command        : ${BIN_DIR}/install-on-linux"
echo "  KDE GUI wizard     : ${BIN_DIR}/install-on-linux-gui"
echo "  Dolphin right-click: ${KIO_SERVICEMENU_DIR}/install-on-linux-servicemenu.desktop"
echo "  Start Menu launcher: ${APPS_DIR}/install-on-linux-gui.desktop"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "Tip: ${BIN_DIR} is not in your current PATH."
    echo "Run: echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
    ;;
esac
