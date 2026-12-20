# iOS App Signer — Linux Mint Port

Native Linux Mint port of **iOS App Signer** written in **Rust**, embedding [`zsign-rs`](https://crates.io/crates/zsign-rs) for pure-Rust iOS code signing and **GTK 4** for a native desktop GUI that blends into Cinnamon, MATE, and Xfce.

It compiles to a **single self-contained binary** (`ios-app-signer`) providing both:
- A native **GTK 4 desktop GUI** (drag-and-drop, certificate & profile stores, customization fields, live progress & log viewer, Nemo file reveal).
- A full **CLI** for scripting and CI/CD (with optional headless `--no-default-features` build without GTK 4).

No macOS, Xcode, `/usr/bin/codesign`, `/usr/bin/security`, or external `zsign` binary is required.

## Supported Input Formats
- `.ipa` (handles case-insensitive `Payload/` / `payload/` on ext4)
- `.deb` (`ar` + `data.tar`, `.gz`, `.bz2`, `.lzma`, `.xz`, `.zst`)
- `.app` and `.appex` bundle directories
- `.xcarchive` (`Products/Applications/`)
- `http://` and `https://` URLs pointing to `.ipa` or `.deb` files

## Prerequisites on Linux Mint

- **Linux Mint 21.x / 22.x** (GTK 4.6+ runtime `libgtk-4-1`)
- To **build from source**:
  ```bash
  sudo apt-get update
  sudo apt-get install -y build-essential cmake pkg-config libgtk-4-dev desktop-file-utils
  ```
  Plus Rust toolchain (`rustup`, stable Rust >= 1.92).

## Build & Install `.deb` Package (Recommended)

```bash
cd linux
./packaging/build-deb.sh
sudo apt install ./dist/ios-app-signer_1.15.0_$(dpkg --print-architecture).deb
```

This installs:
- `/usr/bin/ios-app-signer`
- `/usr/share/applications/io.github.dantheman827.ios-app-signer.desktop`
- Hicolor app icons (`16x16` through `512x512` PNG + scalable SVG)

### User-local install (without `sudo`)
```bash
cd linux
./packaging/install-local.sh
```

### Headless CLI-only build (no GTK 4 required)
```bash
cd linux
cargo build --release --no-default-features
```

## Storage Locations (XDG)

| Data | Location |
| :--- | :--- |
| Config | `~/.config/ios-app-signer/config.json` (passwords are never saved) |
| Certificates | `~/.local/share/ios-app-signer/certs/` |
| Provisioning Profiles | `~/.local/share/ios-app-signer/profiles/` |
| Session Logs | `~/.local/state/ios-app-signer/logs/` |

## Usage

### Desktop GUI
Launch **iOS App Signer** from your Linux Mint application menu, or run:
```bash
ios-app-signer
# or pre-load a file:
ios-app-signer gui MyApp.ipa
```

### Command Line

```bash
# Sign with a PKCS#12 (.p12) identity and provisioning profile
IOS_APP_SIGNER_PASSWORD="secret" ios-app-signer sign input.ipa \
  -o signed.ipa \
  --p12 cert.p12 \
  -m app.mobileprovision \
  -b com.example.myapp \
  -n "My App" \
  --short-version 1.2.3 \
  --version-code 42 \
  --no-get-task-allow

# Sign with PEM certificate + unencrypted PKCS#8 private key
ios-app-signer sign input.ipa -o signed.ipa --cert cert.pem --key key.pem -m app.mobileprovision

# Ad-hoc sign (no certificate identity)
ios-app-signer sign input.ipa -o signed.ipa --adhoc

# Sign with custom entitlements override and skip PlugIns bundle ID rewrites
ios-app-signer sign input.ipa -o signed.ipa --p12 cert.p12 -p secret -e custom.plist --ignore-plugins

# Inspect a .mobileprovision, .p12, .ipa, or .app
ios-app-signer inspect app.mobileprovision
ios-app-signer inspect cert.p12 -p secret
ios-app-signer inspect signed.ipa --json

# Verify embedded code signature and page hashes
ios-app-signer verify signed.ipa

# Manage local certificate & profile stores
ios-app-signer certs import cert.p12
ios-app-signer certs list
ios-app-signer profiles import app.mobileprovision
ios-app-signer profiles list
```

## Getting Certificates & Provisioning Profiles on Linux

Because Xcode is macOS-only, obtain your signing assets via one of these routes:
1. Export your Apple signing certificate + private key as a `.p12` from Keychain Access on a Mac and download your `.mobileprovision` from the Apple Developer Portal.
2. Generate a CSR with OpenSSL on Linux (`openssl req -new -newkey rsa:2048 -nodes -keyout dev.key -out dev.csr`), upload it to the Apple Developer Portal, download the issued `.cer`, convert it to PEM, and bundle it into a `.p12`:
   ```bash
   openssl x509 -inform DER -in ios_development.cer -out dev.pem
   openssl pkcs12 -export -inkey dev.key -in dev.pem -out dev.p12
   ```

## Installing Signed IPAs from Linux Mint

Pair with `libimobiledevice` / `ideviceinstaller` to install signed `.ipa` packages over USB:
```bash
sudo apt install ideviceinstaller
ideviceinstaller -i signed.ipa
```

## Limitations & Notes
- Passwords for `.p12` files are never written to disk in `config.json`. Use `--password` or `IOS_APP_SIGNER_PASSWORD` in CLI mode.
- Encrypted PEM private keys are not supported directly by `zsign-core`; convert them to `.p12` or unencrypted PKCS#8 PEM first.
- Ad-hoc signing and `--sha256-only` currently require single-architecture Mach-O binaries.
- `verify` validates signature structure, `CodeResources` presence, and recomputed code-page hashes locally (full Apple root trust chain verification requires Apple's trust store).
