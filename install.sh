#!/bin/sh
# Builds Sift and installs it as `sift` on your PATH.
#   ./install.sh                 installs to ~/.local/bin
#   BIN_DIR=/some/dir ./install.sh
set -eu

cd "$(dirname "$0")"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"

command -v auk >/dev/null 2>&1 || { echo "install.sh: auk not found on PATH" >&2; exit 1; }

# The bundled extensions are built into the program: regenerate them from extensions/.
if command -v python3 >/dev/null 2>&1; then
  python3 scripts/bundle_extensions.py >/dev/null
else
  echo "install.sh: python3 not found; using the bundled extensions already in src/bundled.auk" >&2
fi

echo "Installing dependencies..."
raft install >/dev/null

echo "Running tests..."
auk test >/dev/null || { echo "install.sh: tests failed; run 'auk test' to see why" >&2; exit 1; }

echo "Building..."
auk build src/main.auk -o sift

mkdir -p "$BIN_DIR"
cp sift "$BIN_DIR/sift"
chmod +x "$BIN_DIR/sift"
echo "Installed: $BIN_DIR/sift"

# Older installs copied the bundled extensions to your config folder, where they would now
# shadow the built-in versions. Remove copies identical to the bundled ones; keep edited ones.
EXT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/sift/extensions"
for f in extensions/*.toml; do
  dest="$EXT_DIR/$(basename "$f")"
  [ -e "$dest" ] || continue
  if cmp -s "$f" "$dest"; then
    rm "$dest"
  else
    echo "Note: $dest overrides the built-in $(basename "$f"); delete it to use the built-in one"
  fi
done

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo "Note: $BIN_DIR is not on your PATH. Add this to your shell profile:"
     echo "  export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac
