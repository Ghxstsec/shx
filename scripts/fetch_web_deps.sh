#!/usr/bin/env bash
# Vendor xterm.js into the package so the WebUI works offline (CTF / air-gapped).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/src/shx/web/vendor"
mkdir -p "$DEST"

XTERM_VERSION="${XTERM_VERSION:-5.5.0}"
FIT_VERSION="${FIT_VERSION:-0.10.0}"
BASE="https://cdn.jsdelivr.net/npm"

curl -fsSL "$BASE/@xterm/xterm@${XTERM_VERSION}/lib/xterm.js" -o "$DEST/xterm.js"
curl -fsSL "$BASE/@xterm/xterm@${XTERM_VERSION}/css/xterm.css" -o "$DEST/xterm.css"
curl -fsSL "$BASE/@xterm/addon-fit@${FIT_VERSION}/lib/addon-fit.js" -o "$DEST/xterm-addon-fit.js"

echo "xterm.js vendored into $DEST"
