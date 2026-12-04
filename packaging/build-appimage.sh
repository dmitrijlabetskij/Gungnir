#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${ARCH:-x86_64}"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/warp-vps-appimage.XXXXXX")"
APPDIR="$BUILD_DIR/AppDir"
OUT="$ROOT/dist"
trap 'rm -rf "$BUILD_DIR"' EXIT
chmod 0755 "$BUILD_DIR"

if [[ "$ARCH" != "x86_64" ]]; then
  echo "Пока поддерживается только ARCH=x86_64 (получено: $ARCH)" >&2
  exit 2
fi
command -v cargo >/dev/null || { echo "Не найдена команда cargo" >&2; exit 2; }

APPIMAGETOOL_BIN="${APPIMAGETOOL_BIN:-$ROOT/packaging/appimagetool-x86_64.AppImage}"
if [[ ! -f "$APPIMAGETOOL_BIN" ]]; then
  echo "Не найден локальный appimagetool: $APPIMAGETOOL_BIN" >&2
  exit 2
fi
if [[ ! -x "$APPIMAGETOOL_BIN" ]]; then
  echo "Локальный appimagetool не является исполняемым файлом: $APPIMAGETOOL_BIN" >&2
  echo "Исправьте права: chmod +x $APPIMAGETOOL_BIN" >&2
  exit 2
fi

SING_BOX_BIN="${SING_BOX_BIN:-$(command -v sing-box || true)}"
XRAY_BIN="${XRAY_BIN:-$(command -v xray || true)}"
WGCF_BIN="${WGCF_BIN:-$(command -v wgcf || true)}"
USQUE_BIN="${USQUE_BIN:-$(command -v usque || true)}"
if [[ -z "$SING_BOX_BIN" || ! -x "$SING_BOX_BIN" ]]; then
  echo "Передайте SING_BOX_BIN=/path/to/sing-box (версия с TUN и VLESS/Hysteria2)" >&2
  exit 2
fi
if [[ -z "$XRAY_BIN" || ! -x "$XRAY_BIN" ]]; then
  echo "Передайте XRAY_BIN=/path/to/xray: он нужен для VLESS + Reality + XHTTP" >&2
  exit 2
fi
if [[ -z "$WGCF_BIN" || ! -x "$WGCF_BIN" ]]; then
  echo "Передайте WGCF_BIN=/path/to/wgcf (для регистрации WARP)" >&2
  exit 2
fi
if [[ -z "$USQUE_BIN" || ! -x "$USQUE_BIN" ]]; then
  echo "Передайте USQUE_BIN=/path/to/usque (для MASQUE)" >&2
  exit 2
fi

mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/licenses/Warp-VPS" "$APPDIR/usr/share/licenses/wgcf" "$APPDIR/usr/share/licenses/usque" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps" "$OUT"
chmod 0755 "$APPDIR"
install -m 0644 "$ROOT/LICENSE" "$APPDIR/usr/share/licenses/Warp-VPS/LICENSE"
install -m 0644 "$ROOT/packaging/wgcf-LICENSE" "$APPDIR/usr/share/licenses/wgcf/LICENSE"
install -m 0644 "$ROOT/packaging/usque-LICENSE" "$APPDIR/usr/share/licenses/usque/LICENSE"

cargo build --manifest-path "$ROOT/Cargo.toml" --locked --release --target-dir "$BUILD_DIR/target"
install -m 0755 "$BUILD_DIR/target/release/warp-vps" "$APPDIR/usr/bin/warp-vps"
install -m 0755 "$SING_BOX_BIN" "$APPDIR/usr/bin/sing-box"
install -m 0755 "$XRAY_BIN" "$APPDIR/usr/bin/xray"
install -m 0755 "$WGCF_BIN" "$APPDIR/usr/bin/wgcf"
install -m 0755 "$USQUE_BIN" "$APPDIR/usr/bin/usque"
# Keep executable bits explicit: AppImage uses these modes inside the SquashFS image.
chmod 0755 "$APPDIR/usr/bin/warp-vps" "$APPDIR/usr/bin/sing-box" "$APPDIR/usr/bin/xray"
install -m 0755 "$ROOT/packaging/AppRun" "$APPDIR/AppRun"
install -m 0644 "$ROOT/packaging/warp-vps.desktop" "$APPDIR/warp-vps.desktop"
install -m 0644 "$ROOT/packaging/warp-vps.desktop" "$APPDIR/usr/share/applications/warp-vps.desktop"
install -m 0644 "$ROOT/packaging/warp-vps.svg" "$APPDIR/warp-vps.svg"
install -m 0644 "$ROOT/packaging/warp-vps.svg" "$APPDIR/usr/share/icons/hicolor/scalable/apps/warp-vps.svg"
install -m 0644 "$ROOT/packaging/warp-vps.png" "$APPDIR/warp-vps.png"
ln -s warp-vps.png "$APPDIR/.DirIcon"
install -m 0644 "$ROOT/README.md" "$APPDIR/README.md"
install -m 0644 "$ROOT/packaging/THIRD_PARTY_NOTICES.md" "$APPDIR/THIRD_PARTY_NOTICES.md"

# mksquashfs preserves mode bits even with -root-owned. Ensure ordinary users can
# traverse the AppImage tree after it is mounted, including builds run with umask 077.
chmod -R a+rX "$APPDIR"
chmod 0755 "$APPDIR/AppRun" "$APPDIR/usr/bin/"*

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)"
TOOL_ARGS=()
if [[ -n "${APPIMAGE_RUNTIME_FILE:-}" ]]; then
  TOOL_ARGS+=(--runtime-file "$APPIMAGE_RUNTIME_FILE")
fi
# appimagetool itself can run without FUSE on a build machine.
ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$APPIMAGETOOL_BIN" "${TOOL_ARGS[@]}" "$APPDIR" "$OUT/Warp-VPS-$VERSION-x86_64.AppImage"
chmod 0755 "$OUT/Warp-VPS-$VERSION-x86_64.AppImage"
echo "Создано: $OUT/Warp-VPS-$VERSION-x86_64.AppImage"
