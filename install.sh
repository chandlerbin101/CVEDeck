#!/usr/bin/env bash
# CVEDeck installer — builds the native app and installs it on macOS or Linux.
#
#   ./install.sh             # build + install for current user (~/Applications on macOS, ~/.local on Linux)
#   ./install.sh --system    # build + install system-wide (/Applications on macOS, /usr/local on Linux)
#   ./install.sh --uninstall # remove CVEDeck
#   ./install.sh --deps      # only print required system packages
#   ./install.sh --yes       # install missing dependencies / Rust without asking
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP=cvedeck
BIN_NAME=cvedeck
OS_NAME="$(uname -s)"
SYSTEM=0
MODE=install
YES=0

for arg in "$@"; do
  case "$arg" in
    --system) SYSTEM=1 ;;
    --uninstall) MODE=uninstall ;;
    --deps) MODE=deps ;;
    -y|--yes) YES=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg"; exit 1 ;;
  esac
done

c_green='\033[1;32m'; c_yellow='\033[1;33m'; c_red='\033[1;31m'; c_reset='\033[0m'
info()  { printf "${c_green}==>${c_reset} %s\n" "$*"; }
warn()  { printf "${c_yellow}warn:${c_reset} %s\n" "$*"; }
die()   { printf "${c_red}error:${c_reset} %s\n" "$*" >&2; exit 1; }
ask()   { [ "$YES" -eq 1 ] && return 0; printf "%s [Y/n] " "$1"; read -r a; [ -z "$a" ] || [ "$a" = y ] || [ "$a" = Y ]; }

ensure_rust() {
  if ! command -v cargo >/dev/null; then
    [ -x "$HOME/.cargo/bin/cargo" ] && export PATH="$HOME/.cargo/bin:$PATH"
  fi
  if ! command -v cargo >/dev/null; then
    warn "Rust is not installed."
    if ask "Install Rust with rustup (https://rustup.rs, user-local)?"; then
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
      export PATH="$HOME/.cargo/bin:$PATH"
    else
      die "cargo (Rust) is required."
    fi
  fi
}

# ==============================================================================
# macOS (Darwin — Apple Silicon & Intel)
# ==============================================================================
if [ "$OS_NAME" = "Darwin" ]; then
  if [ "$SYSTEM" -eq 1 ]; then
    MAC_APP_DIR="/Applications"
    BIN_DIR="/usr/local/bin"
    SUDO=sudo
    [ "$(id -u)" -eq 0 ] && SUDO=""
  else
    MAC_APP_DIR="$HOME/Applications"
    BIN_DIR="$HOME/.local/bin"
    SUDO=""
  fi
  BUNDLE_TARGET="$MAC_APP_DIR/CVEDeck.app"

  if [ "$MODE" = deps ]; then
    info "CVEDeck macOS build dependencies:"
    echo "  xcode-select --install   # Xcode Command Line Tools"
    echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 0
  fi

  if [ "$MODE" = uninstall ]; then
    info "Removing CVEDeck from macOS…"
    $SUDO rm -rf "$BUNDLE_TARGET"
    $SUDO rm -f "$BIN_DIR/$BIN_NAME"
    info "Done. (Your local database in ~/Library/Application Support/io.github.hacker2025998.cvedeck was left untouched.)"
    exit 0
  fi

  if ! xcode-select -p >/dev/null 2>&1; then
    die "Xcode Command Line Tools are required. Run: xcode-select --install"
  fi

  ensure_rust

  info "Building CVEDeck (macOS release)…"
  ( cd "$REPO_DIR/src-tauri" && cargo build --release )
  BIN="$REPO_DIR/src-tauri/target/release/$BIN_NAME"
  [ -x "$BIN" ] || die "Built binary not found at $BIN"

  info "Packaging CVEDeck.app into $BUNDLE_TARGET …"
  $SUDO mkdir -p "$BUNDLE_TARGET/Contents/MacOS" "$BUNDLE_TARGET/Contents/Resources" "$BIN_DIR"
  $SUDO install -m755 "$BIN" "$BUNDLE_TARGET/Contents/MacOS/CVEDeck"
  if [ -f "$REPO_DIR/src-tauri/icons/icon.icns" ]; then
    $SUDO install -m644 "$REPO_DIR/src-tauri/icons/icon.icns" "$BUNDLE_TARGET/Contents/Resources/icon.icns"
  fi
  cat <<'PLIST' | $SUDO tee "$BUNDLE_TARGET/Contents/Info.plist" >/dev/null
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDisplayName</key><string>CVEDeck</string>
  <key>CFBundleExecutable</key><string>CVEDeck</string>
  <key>CFBundleIconFile</key><string>icon.icns</string>
  <key>CFBundleIdentifier</key><string>io.github.hacker2025998.cvedeck</string>
  <key>CFBundleName</key><string>CVEDeck</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.2.0</string>
  <key>CFBundleVersion</key><string>0.2.0</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

  $SUDO xattr -cr "$BUNDLE_TARGET" 2>/dev/null || true
  $SUDO codesign --force --deep --sign - "$BUNDLE_TARGET" 2>/dev/null || true
  $SUDO ln -sf "$BUNDLE_TARGET/Contents/MacOS/CVEDeck" "$BIN_DIR/$BIN_NAME"

  info "CVEDeck installed on macOS."
  echo "   • App Bundle: $BUNDLE_TARGET"
  echo "   • CLI Link:   $BIN_DIR/$BIN_NAME"
  exit 0
fi

# ==============================================================================
# Linux (Arch / Ubuntu / Debian / Kali / Fedora)
# ==============================================================================
if [ "$SYSTEM" -eq 1 ]; then
  PREFIX=/usr/local
  SUDO=sudo
  [ "$(id -u)" -eq 0 ] && SUDO=""
else
  PREFIX="$HOME/.local"
  SUDO=""
fi
BIN_DIR="$PREFIX/bin"
APP_DIR="$PREFIX/share/applications"
ICON_ROOT="$PREFIX/share/icons/hicolor"

print_deps() {
  if   command -v pacman  >/dev/null; then
    echo "  Arch:    sudo pacman -S --needed rust webkit2gtk-4.1 gtk3 libappindicator-gtk3 librsvg base-devel"
  elif command -v apt-get >/dev/null; then
    echo "  Ubuntu/Debian: sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file \\"
    echo "                 libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev   # + rustup"
  elif command -v dnf >/dev/null; then
    echo "  Fedora:  sudo dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file \\"
    echo "           libappindicator-gtk3-devel librsvg2-devel rust cargo @development-tools"
  else
    echo "  Install: Rust/cargo, WebKitGTK 4.1, GTK3, libappindicator, librsvg."
  fi
}

if [ "$MODE" = deps ]; then
  info "CVEDeck build dependencies:"; print_deps; exit 0
fi

if [ "$MODE" = uninstall ]; then
  info "Removing CVEDeck…"
  $SUDO rm -f "$BIN_DIR/$BIN_NAME"
  $SUDO rm -f "$APP_DIR/io.github.hacker2025998.$APP.desktop"
  for s in 32 128 256 512; do
    $SUDO rm -f "$ICON_ROOT/${s}x${s}/apps/$APP.png"
  done
  command -v update-desktop-database >/dev/null && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
  info "Done. (Your local database in ~/.local/share/io.github.hacker2025998.$APP was left untouched.)"
  exit 0
fi

install_system_deps() {
  if command -v pacman >/dev/null; then
    sudo pacman -S --needed --noconfirm webkit2gtk-4.1 gtk3 libappindicator-gtk3 librsvg base-devel curl
  elif command -v apt-get >/dev/null; then
    sudo apt-get update
    sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev \
      libayatana-appindicator3-dev librsvg2-dev pkg-config
  elif command -v dnf >/dev/null; then
    sudo dnf install -y webkit2gtk4.1-devel openssl-devel curl wget file libappindicator-gtk3-devel \
      librsvg2-devel pkgconf-pkg-config
    sudo dnf group install -y development-tools 2>/dev/null || sudo dnf groupinstall -y "Development Tools"
  else
    die "Unknown distribution. Install these yourself, then re-run:\n$(print_deps)"
  fi
}

if ! pkg-config --exists webkit2gtk-4.1 2>/dev/null; then
  warn "WebKitGTK 4.1 development files are missing."
  if ask "Install the system packages now (uses sudo)?"; then install_system_deps; else print_deps; exit 1; fi
fi

ensure_rust

info "Building CVEDeck (release)… this can take a few minutes on first build."
( cd "$REPO_DIR/src-tauri" && cargo build --release ) || {
  warn "Build failed. Make sure the system packages are installed:"; print_deps; exit 1;
}

BIN="$REPO_DIR/src-tauri/target/release/$BIN_NAME"
[ -x "$BIN" ] || die "Built binary not found at $BIN"

info "Installing to $PREFIX …"
$SUDO install -Dm755 "$BIN" "$BIN_DIR/$BIN_NAME"

for s in 32 128 256 512; do
  src="$REPO_DIR/src-tauri/icons/${s}x${s}.png"
  [ -f "$src" ] && $SUDO install -Dm644 "$src" "$ICON_ROOT/${s}x${s}/apps/$APP.png"
done

$SUDO install -Dm644 "$REPO_DIR/assets/io.github.hacker2025998.$APP.desktop" \
  "$APP_DIR/io.github.hacker2025998.$APP.desktop"
$SUDO sed -i "s|^Exec=.*|Exec=$BIN_DIR/$BIN_NAME|" "$APP_DIR/io.github.hacker2025998.$APP.desktop"

command -v update-desktop-database >/dev/null && $SUDO update-desktop-database "$APP_DIR" 2>/dev/null || true
command -v gtk-update-icon-cache >/dev/null && $SUDO gtk-update-icon-cache -q "$ICON_ROOT" 2>/dev/null || true

info "CVEDeck installed."
echo "   • Binary:   $BIN_DIR/$BIN_NAME"
echo "   • Launcher: look for 'CVEDeck' in your app menu, or run: $BIN_NAME"
if [ "$SYSTEM" -eq 0 ]; then
  case ":$PATH:" in *":$BIN_DIR:"*) ;; *) warn "$BIN_DIR is not in your PATH — add it to run 'cvedeck' from a terminal.";; esac
fi
