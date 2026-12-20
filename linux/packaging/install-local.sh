#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/.." && pwd)"

PKG_NAME="ios-app-signer"
PREFIX="${HOME}/.local"

echo "Building ${PKG_NAME} (release)..."
(cd "${LINUX_DIR}" && cargo build --release)

mkdir -p \
    "${PREFIX}/bin" \
    "${PREFIX}/share/applications" \
    "${PREFIX}/share/icons/hicolor/scalable/apps"

install -m 0755 "${LINUX_DIR}/target/release/${PKG_NAME}" "${PREFIX}/bin/${PKG_NAME}"
install -m 0644 \
    "${SCRIPT_DIR}/io.github.dantheman827.ios-app-signer.desktop" \
    "${PREFIX}/share/applications/io.github.dantheman827.ios-app-signer.desktop"

ICONSET_DIR="${REPO_ROOT}/AppSigner/Assets.xcassets/AppIcon.appiconset"
for size in 16x16 32x32 64x64 128x128 256x256 512x512; do
    if [[ -f "${ICONSET_DIR}/${size}.png" ]]; then
        mkdir -p "${PREFIX}/share/icons/hicolor/${size}/apps"
        install -m 0644 \
            "${ICONSET_DIR}/${size}.png" \
            "${PREFIX}/share/icons/hicolor/${size}/apps/${PKG_NAME}.png"
    fi
done

if [[ -f "${REPO_ROOT}/document-sign.svg" ]]; then
    install -m 0644 \
        "${REPO_ROOT}/document-sign.svg" \
        "${PREFIX}/share/icons/hicolor/scalable/apps/${PKG_NAME}.svg"
fi

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "${PREFIX}/share/applications" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "${PREFIX}/share/icons/hicolor" || true
fi

echo "Installed ${PKG_NAME} into ${PREFIX}"
echo "Make sure ${PREFIX}/bin is on your PATH."
