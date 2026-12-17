# Maintaining the setup

The setup has two halves that must match:

- **This repository**: the lifter (`lifter/`, `tools/apply_hooks.py`, `tools/ordinals.txt`, copied from
  mxwin), `tools/gen_imports.py` (our variant: reads the pack's `shims.txt`), the build driver
  `tools/build.py`, the minimal C headers in `sysinc/`, and `game/` (supported exe hashes, DLL list,
  runtime hooks, default settings).
- **The runtime pack** (`gow-ipad-pack-<mxwin commit>.zip`, a release asset), built from mxwin and mx11.
  It holds `lib/libmxwrt.a` (runtime, shims, Metal backend, UIKit host, mx11 translator; arm64 iOS),
  `include/rt.h`, `shims.txt`, the app template (`Info.plist.in`, `Settings.bundle`), link stubs (`sdk/`:
  library install names and symbol names cut from the iOS SDK's .tbd files, no code) and `pack.json`. The
  setup refuses a pack whose recorded lifter hashes differ from this repository's lifter.

The lifted code calls runtime helpers by name (rt.h, `I_*` imports, `rt_hook_*`), so the lifter and the
runtime must come from the same mxwin commit.

## Making a release (WSL, with the iOS SDK at ~/gow-sdk)

```
REV=<mxwin commit> maintainer/sync_lifter.sh     # lifter files from that commit
REV=<mxwin commit> maintainer/build_pack.sh      # -> dist/gow-ipad-pack-<rev>.zip
```
`build_pack.sh` packs committed code only (`git archive`). It takes the system symbols lifted code needs
from an iPad build's objects (`LIFTED_OBJS`, default `~/mxw/ios/gow/obj-O2-O1-O2`), plus everything in
libcompiler_rt and libsystem_m. Pin `MX11_REV` (the pack records it in `pack.json`): it defaults to mx11 HEAD.

Then test on Windows, from a clean folder, the way a player runs it: `setup.bat`, install the IPA, and
boot to gameplay with a save. Upload the pack as a release asset. Put its URL and SHA-256 in
`game/game.json` (`pack_url`, `pack_sha256`) so the setup can download it.

## When Steam updates the game

The runtime hooks in `game/game.json` are addresses in one exact `GoW.exe`. A new exe needs new hook
addresses (find the same functions again), a new `MXW_ENTRY` in `game/env.txt` (the CRT start routine;
the header entry is SteamStub's) and a new hash in `exe_sha256`. Until then the setup refuses the new
build with a clear message.

## Checks done when this was set up (2026-12-16)

- `sysinc/` against the SDK headers: lifted files compiled both ways give the same machine code (only the
  SDK version field in the object header differs).
- Lift on Windows (Python 3.15, iced-x86 1.22.0) against WSL (Python 3.14): all 172 generated files
  byte-identical apart from line endings.
- Link against the stubs against a link with the full SDK (same objects): compared bind tables and
  load commands.

## Visual C++ runtime versions (2026-12-17)

Players lift the `ucrtbase.dll`, `vcruntime140*.dll` and `msvcp140.dll` of their own PC, so the lifter has
to handle every build of them. Tested with GoW on the desktop host (null backend, 240 s of scripted
gameplay from a save):

| DLL set | ucrtbase | MSVC | result |
| --- | --- | --- | --- |
| this PC | 10.0.26100.10248 | 14.51 | gameplay, no error |
| A | 10.0.22000.832 | 14.44 | gameplay, no error (crashed in memset before mxwin 82d50cc) |
| B | 10.0.10240 | 14.29 | gameplay, no error (crashed in memcpy before mxwin 82d50cc) |
| C | 10.0.20348 | 14.30 | gameplay, no error |

mxwin 82d50cc (branch `lift-tables`) added the two jump-table forms these needed: `add rB,rX; jmp rB`
with the operands swapped (also the memset in libScePad/Gnm/GpuAddress/JobManager) and a table placed right after the
`jmp` (Windows 10 RTM memcpy). Set B also imports `GetFullPathNameA`, `Get/SetCurrentDirectoryA` and
`ReadConsoleInputA`, which the runtime does not have; GoW never called them in the run. If a crash
report names a `ucrtbase.dll+offset` that no lifted frame claims, ask for that PC's DLLs and lift them
the same way (`build.py --msvc <folder>`).
