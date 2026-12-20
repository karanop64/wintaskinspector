#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$HOME/.local/share/WinTaskInspector"
BIN_DIR="$HOME/.local/bin"
DESKTOP_DIR="$HOME/.local/share/applications"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$APP_DIR" "$BIN_DIR" "$DESKTOP_DIR"
cp "$SRC_DIR/WinTaskInspector" "$APP_DIR/WinTaskInspector"
chmod +x "$APP_DIR/WinTaskInspector"
ln -sf "$APP_DIR/WinTaskInspector" "$BIN_DIR/wintask-inspector"

cat > "$DESKTOP_DIR/wintask-inspector.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=WinTask Inspector
Comment=Cross-Platform Process & Suspicious File Monitor
Exec=$APP_DIR/WinTaskInspector
Terminal=false
Categories=System;Security;Utility;
EOF

echo "WinTask Inspector installed! Run 'wintask-inspector' or launch from your Applications menu."
