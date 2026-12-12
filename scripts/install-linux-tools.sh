#!/usr/bin/env bash
set -euo pipefail

# Full Linux/Kali/Ubuntu installer for Swamp Titi (BB V13 Android)
# Usage: ./scripts/install-linux-tools.sh [--all] [--with-frida]

WITH_FRIDA=0
for arg in "$@"; do
  case "$arg" in
    --all) WITH_FRIDA=1 ;;
    --with-frida) WITH_FRIDA=1 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "=== Swamp Titi (BB V13 Android) — Full Linux Tooling Installer ==="

if command -v apt-get >/dev/null 2>&1; then
  echo "[1/3] Installing system & Android tools via apt (openjdk, adb, aapt, apktool, jadx)..."
  sudo apt-get update -y
  sudo apt-get install -y python3 python3-pip openjdk-17-jre-headless adb aapt apktool || true
  if apt-cache show jadx >/dev/null 2>&1; then
    sudo apt-get install -y jadx || true
  else
    echo "[!] Package 'jadx' not in apt repo; install latest release from https://github.com/skylot/jadx/releases"
  fi
else
  echo "[!] Non-apt distro detected; ensure python3, java, jadx, apktool, adb, and aapt2 are installed."
fi

echo "[2/3] Installing Python dynamic tools (mitmproxy${WITH_FRIDA:+, frida-tools})..."
python3 -m pip install --user mitmproxy
if [ "$WITH_FRIDA" -eq 1 ]; then
  python3 -m pip install --user frida-tools
fi

echo "[3/3] Registering editable CLI ('bb' & 'swamp-titi')..."
cd "$REPO_ROOT"
python3 -m pip install --user --no-build-isolation --no-deps -e .

echo ""
echo "=== Verifying via bb doctor ==="
python3 "$REPO_ROOT/bb" doctor --no-catalog || true
echo ""
echo "Done. Ensure 'omp' CLI is installed and configured (omp models --json)."
