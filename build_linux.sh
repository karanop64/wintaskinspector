#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "1. Building standalone Linux binary (dist/WinTaskInspector)..."
python3 -m PyInstaller --noconfirm --clean --onefile --windowed \
  --name WinTaskInspector \
  --add-data "assets:assets" \
  desktop_app.py

echo "2. Packaging Linux installer bundle (dist/WinTaskInspector-Linux.tar.gz)..."
mkdir -p dist/linux_pkg
cp dist/WinTaskInspector dist/linux_pkg/WinTaskInspector
cp installer/install_linux.sh dist/linux_pkg/install.sh
chmod +x dist/linux_pkg/WinTaskInspector dist/linux_pkg/install.sh
tar -czf dist/WinTaskInspector-Linux.tar.gz -C dist/linux_pkg .

echo "Build complete:"
ls -lh dist/WinTaskInspector dist/WinTaskInspector-Linux.tar.gz
