#!/bin/bash
# Maintainers only (WSL, with the iOS SDK): build the runtime pack the player's setup links God of War
# against. The pack holds no game code or data: the mxwin runtime and its Win32 shims, mx11's
# DXBC -> MSL translator, the Metal backend and the UIKit host, compiled for arm64 iOS into one static
# library, plus link stubs (system library and symbol names only) so the player's PC needs no Apple SDK.
#
#   usage: maintainer/build_pack.sh [out.zip]
#   MXWIN (default /mnt/d/Ports/mxwin), MX11 (/mnt/d/Ports/mx11): checkouts; REV (default HEAD) is the
#   mxwin commit, MX11_REV the mx11 one. Uncommitted changes are never packed (git archive).
#   SDK (~/gow-sdk/SDKs/iPhoneOS.sdk), LLVM (~/llvm20/bin), J (jobs).
#
# The lifter in this repository (lifter/, tools/) must come from the same mxwin commit as the pack:
# the lifted code calls runtime helpers by name. maintainer/sync_lifter.sh copies them.
set -euo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
MXWIN=${MXWIN:-/mnt/d/Ports/mxwin}; MX11=${MX11:-/mnt/d/Ports/mx11}
REV=$(git -C "$MXWIN" rev-parse "${REV:-HEAD}"); MX11_REV=$(git -C "$MX11" rev-parse "${MX11_REV:-HEAD}")
SDK=${SDK:-$HOME/gow-sdk/SDKs/iPhoneOS.sdk}
BIN=${LLVM:-$HOME/llvm20/bin}
J=${J:-12}
OUTZIP=${1:-$R/dist/gow-ipad-pack-${REV:0:8}.zip}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/mxwin" "$W/mx11" "$W/obj" "$W/pack/lib" "$W/pack/include" "$W/pack/app"
git -C "$MXWIN" archive "$REV" | tar -x -C "$W/mxwin"
git -C "$MX11" archive "$MX11_REV" | tar -x -C "$W/mx11"
L=$W/mxwin; X=$W/mx11

# the lifter here must be mxwin's at REV
for f in lifter/winlift.py lifter/pe.py lifter/ehpads.py tools/apply_hooks.py tools/ordinals.txt; do
  cmp -s "$L/$f" "$R/$f" || { echo "$f differs from mxwin $REV: run maintainer/sync_lifter.sh"; exit 1; }
done

# runtime objects, with build_ios.sh's flags (debug info left out: it changes no code, only the size)
MIN=17.0
CXX="$BIN/clang++ -target arm64-apple-ios$MIN -mcpu=apple-m1 -isysroot $SDK -nostdinc++ -isystem $SDK/usr/include/c++/v1"
MXF="-DMXW_MX11 -I$X/src -DMXW_IOS -DMXW_METAL"
# the translator's identity for the shader disk cache, as build_ios.sh writes it
MXREV=$(cat "$X"/src/*/*.cpp "$X"/src/*/*.h | sha1sum | cut -c1-16)
printf 'extern "C" const char mx11_rev[] = "%s";\n' "$MXREV" > "$W/mx11_rev.cpp"
export CXX MXF L W
one() {
  local s=$1 o=$W/obj/$(echo "$1" | sed "s|^$W/||; s|/|_|g").o
  case $s in
    *.mm) $CXX -std=c++17 -O2 -g0 -x objective-c++ -fobjc-arc -fexceptions -w $MXF -I"$L/rt" -c "$s" -o "$o" ;;
    *)    $CXX -std=c++17 -O2 -g0 -ffp-contract=off -fexceptions -w $MXF -I"$L/rt" -c "$s" -o "$o" ;;
  esac || { echo "FAIL $s"; exit 1; }
}
export -f one
printf "%s\n" "$L"/rt/*.cpp "$L"/rt/shims/*.cpp "$L"/rt/gfx/*.cpp "$L"/rt/gfx/*.mm "$L"/rt/ios/*.mm \
              "$W/mx11_rev.cpp" "$X"/src/dxbc/dxbc.cpp "$X"/src/msl/msl.cpp | xargs -P "$J" -I{} bash -c 'one {}'
rm -f "$W/pack/lib/libmxwrt.a"
"$BIN/llvm-ar" rcs "$W/pack/lib/libmxwrt.a" "$W"/obj/*.o
echo "runtime: $(ls "$W"/obj/*.o | wc -l) objects, $(du -m "$W/pack/lib/libmxwrt.a" | cut -f1) MB"

# what the player's setup compiles against and with
cp "$L/rt/rt.h" "$W/pack/include/"
grep -ho '^SHIM([A-Za-z0-9_]*, *[A-Za-z0-9_]*)' "$L"/rt/*.cpp "$L"/rt/shims/*.cpp \
  | sed -E 's/^SHIM\(([A-Za-z0-9_]+), *([A-Za-z0-9_]+)\)/\1 \2/' | sort -u > "$W/pack/shims.txt"
cp "$L/ios/Info.plist.in" "$W/pack/app/"
cp -r "$L/ios/games/gow/Settings.bundle" "$W/pack/app/"

# link stubs: the system symbols the runtime and the lifted code use, filtered from the SDK's stubs
"$BIN/llvm-nm" -u --just-symbol-name "$W"/obj/*.o 2>/dev/null | grep -v ':$' | sort -u > "$W/undef.txt"
"$BIN/llvm-nm" --defined-only --just-symbol-name "$W"/obj/*.o 2>/dev/null | grep -v ':$' | sort -u > "$W/def.txt"
comm -23 "$W/undef.txt" "$W/def.txt" > "$W/need.txt"
cat "$R/maintainer/lifted_syms.txt" >> "$W/need.txt"
# and what real lifted code uses: the objects of an iPad build of the game (build_ios.sh), when there
LIFTED_OBJS=${LIFTED_OBJS:-$HOME/mxw/ios/gow/obj-O2-O1-O2}
if [ -d "$LIFTED_OBJS" ]; then
  find "$LIFTED_OBJS" -name '*.o' -print0 | xargs -0 "$BIN/llvm-nm" -u --just-symbol-name 2>/dev/null | grep -v ':$' | sort -u >> "$W/need.txt"
else
  echo "warning: no lifted objects at $LIFTED_OBJS: the stubs hold only maintainer/lifted_syms.txt for lifted code"
fi
sort -u -o "$W/need.txt" "$W/need.txt"
python3 -I "$R/maintainer/make_stubs.py" "$SDK" "$W/need.txt" "$W/pack/sdk" \
  --all /usr/lib/system/libcompiler_rt.dylib --all /usr/lib/system/libsystem_m.dylib \
  /usr/lib/libSystem.B.dylib /usr/lib/libc++.1.dylib /usr/lib/libz.1.dylib /usr/lib/libobjc.A.dylib \
  UIKit Foundation CoreFoundation QuartzCore Metal AudioToolbox AVFoundation GameController CoreHaptics \
  CoreGraphics CoreVideo CoreMedia
# -lSystem / -lc++ / -lz look for these names (symbolic links in the SDK; a zip on Windows keeps none)
for a in libSystem:libSystem.B libc++:libc++.1 libz:libz.1 libobjc:libobjc.A; do
  [ -f "$W/pack/sdk/usr/lib/${a#*:}.tbd" ] && cp "$W/pack/sdk/usr/lib/${a#*:}.tbd" "$W/pack/sdk/usr/lib/${a%%:*}.tbd"
done

python3 -I - "$W/pack/pack.json" "$REV" "$MX11_REV" "$MXREV" "$R" <<'PY'
import hashlib, json, sys, os
out, rev, mx11, mxrev, r = sys.argv[1:]
lift = {f: hashlib.sha256(open(os.path.join(r, f), 'rb').read()).hexdigest()
        for f in ['lifter/winlift.py', 'lifter/pe.py', 'lifter/ehpads.py', 'tools/apply_hooks.py', 'tools/ordinals.txt']}
json.dump({'pack_version': 1, 'mxwin': rev, 'mx11': mx11, 'mx11_rev': mxrev, 'ios_min': '17.0',
           'lifter': lift}, open(out, 'w'), indent=1)
PY
mkdir -p "$(dirname "$OUTZIP")"; rm -f "$OUTZIP"
(cd "$W" && zip -qr -X "$OUTZIP" pack)
echo "pack: $OUTZIP ($(du -m "$OUTZIP" | cut -f1) MB), mxwin ${REV:0:8}, mx11 ${MX11_REV:0:8}"
