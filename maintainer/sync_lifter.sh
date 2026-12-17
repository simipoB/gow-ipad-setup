#!/bin/bash
# Copy mxwin's lifter (lifter/, tools/apply_hooks.py, tools/ordinals.txt) at REV into this repository.
# tools/gen_imports.py is this repository's own variant (it reads the pack's shims.txt) and is not copied.
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
MXWIN=${MXWIN:-/mnt/d/Ports/mxwin}; REV=${REV:-HEAD}
for f in lifter/winlift.py lifter/pe.py lifter/ehpads.py tools/apply_hooks.py tools/ordinals.txt; do
  git -C "$MXWIN" show "$REV:$f" > "$R/$f"
done
echo "lifter synced from mxwin $(git -C "$MXWIN" rev-parse --short "$REV")"
