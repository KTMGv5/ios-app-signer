#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/.." && pwd)"

PKG_NAME="ios-app-signer"
VERSION="$(awk -F'"' '/^version = / { print $2; exit }' "${LINUX_DIR}/Cargo.toml")"
ARCH="$(dpkg --print-architecture)"
STRIP_BIN=1

for arg in "$@"; do
    case "$arg" in
        --no-strip) STRIP_BIN=0 ;;
        *)
            echo "Usage: $0 [--no-strip]" >&2
            exit 1
            ;;
    esac
done

echo "Building ${PKG_NAME} v${VERSION} (${ARCH})..."
(cd "${LINUX_DIR}" && cargo build --release)

BIN_SRC="${LINUX_DIR}/target/release/${PKG_NAME}"
if [[ ! -f "${BIN_SRC}" ]]; then
    echo "Release binary not found at ${BIN_SRC}" >&2
    exit 1
fi

DIST_DIR="${LINUX_DIR}/dist"
STAGE_DIR="${DIST_DIR}/pkg_${PKG_NAME}_${VERSION}_${ARCH}"
DEB_OUT="${DIST_DIR}/${PKG_NAME}_${VERSION}_${ARCH}.deb"

rm -rf "${STAGE_DIR}" "${DEB_OUT}"
mkdir -p \
    "${STAGE_DIR}/DEBIAN" \
    "${STAGE_DIR}/usr/bin" \
    "${STAGE_DIR}/usr/share/applications" \
    "${STAGE_DIR}/usr/share/doc/${PKG_NAME}" \
    "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps"

install -m 0755 "${BIN_SRC}" "${STAGE_DIR}/usr/bin/${PKG_NAME}"
if [[ "${STRIP_BIN}" -eq 1 ]] && command -v strip >/dev/null 2>&1; then
    strip "${STAGE_DIR}/usr/bin/${PKG_NAME}"
fi

install -m 0644 \
    "${SCRIPT_DIR}/io.github.dantheman827.ios-app-signer.desktop" \
    "${STAGE_DIR}/usr/share/applications/io.github.dantheman827.ios-app-signer.desktop"

ICONSET_DIR="${REPO_ROOT}/AppSigner/Assets.xcassets/AppIcon.appiconset"
for size in 16x16 32x32 64x64 128x128 256x256 512x512; do
    if [[ -f "${ICONSET_DIR}/${size}.png" ]]; then
        mkdir -p "${STAGE_DIR}/usr/share/icons/hicolor/${size}/apps"
        install -m 0644 \
            "${ICONSET_DIR}/${size}.png" \
            "${STAGE_DIR}/usr/share/icons/hicolor/${size}/apps/${PKG_NAME}.png"
    fi
done

if [[ -f "${REPO_ROOT}/document-sign.svg" ]]; then
    install -m 0644 \
        "${REPO_ROOT}/document-sign.svg" \
        "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/${PKG_NAME}.svg"
fi

if [[ -f "${REPO_ROOT}/LICENSE.txt" ]]; then
    install -m 0644 "${REPO_ROOT}/LICENSE.txt" "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/copyright"
fi
if [[ -f "${LINUX_DIR}/README.md" ]]; then
    install -m 0644 "${LINUX_DIR}/README.md" "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/README.md"
fi

INSTALLED_SIZE="$(du -sk "${STAGE_DIR}/usr" | awk '{print $1}')"

cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Depends: libc6, libgtk-4-1 (>= 4.6)
Recommends: xdg-utils
Installed-Size: ${INSTALLED_SIZE}
Maintainer: iOS App Signer Linux Port Contributors <noreply@github.com>
Homepage: https://github.com/KTMGv5/ios-app-signer
Description: Sign and re-sign iOS apps on Linux Mint
 Native Linux Mint port of iOS App Signer built with Rust, zsign-rs, and GTK 4.
 Supports signing .ipa, .deb, .app, .appex, and .xcarchive inputs with both
 a desktop GUI and a full command-line interface.
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

cat > "${STAGE_DIR}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postrm"

dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${DEB_OUT}"
rm -rf "${STAGE_DIR}"

echo "Built package: ${DEB_OUT}"
