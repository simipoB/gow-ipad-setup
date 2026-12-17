<h1 align="center">God of War for M-series iPad</h1>
<p align="center"><b>Run your own Steam copy of God of War (2018) natively on an M-series iPad.</b><br>
No emulation, no streaming: the game's Windows code is converted once on your PC and runs directly on the iPad, on Metal.</p>

> **This repository contains no game files.** You need your own legally bought copy of *God of War* on Steam
> (the current Steam version). The iPad app is built on your Windows PC from that copy, and you copy the
> game's data over yourself. This is an independent fan project and is **not affiliated with or endorsed by
> Sony Interactive Entertainment or Santa Monica Studio**. *God of War* is a trademark of Sony Interactive Entertainment.

Hi! This repo sets up the **Steam version of God of War** to run natively on an **M-series iPad**. You run
one setup on your Windows PC, it builds the iPad app from your own copy of the game, and you copy your game
folder over.

I made and tested this on my **M5 iPad Pro (12 GB RAM)**, where it runs at a **locked 30 fps**. That's the
only Apple device I have, so I haven't been able to try other iPads or any iPhone. If you try it on another
device, please [open an issue](../../issues) with your iPad model, your iPadOS version and the `mxw.log` file
from the app's folder, whether it works or not. That's how I can find out how it runs on other iPads.

---

## Status

| | |
|---|---|
| Boots, main menu, loads saves | ✅ works |
| Gameplay (exploring, combat, the big fights) | ✅ works |
| Frame rate | ✅ **locked 30 fps** on the M5 iPad Pro, with even frame pacing ⚠️ after long heavy fights the iPad gets hot and some frames come late – see [Performance tips](#performance-tips) |
| Upscaling | ✅ the game's DLSS setting runs on Apple's **MetalFX** (960 × 661 → 1920 × 1322) |
| Performance mode (40 fps at 1440 × 992) | 🧪 set up in the iPad's Settings app, less tested |
| Heat control (render size drops while the iPad is warm) | 🧪 new: tested on the PC, not yet on a hot iPad |
| Controllers (Xbox, DualSense, MFi), rumble | 🧪 built in, not yet confirmed on the iPad |
| On-screen controller when no controller is connected | 🧪 built in (Apple's on-screen controller, no stick clicks) |
| Keyboard and mouse | 🧪 built in (US keyboard layout) |
| Setup on Windows | ✅ Windows 11, fresh PC; Visual C++ runtimes from Windows 10 1507 up to Windows 11 24H2 |
| Free Apple ID (AltStore, SideStore + GetMoreRam) | 🧪 new: should work, not yet tried on a device |
| `copy_to_ipad.bat` (copy the game over USB) | 🧪 new: not yet run against an iPad – copying with the Files app works |
| Other iPads (M1–M4, 8 GB models) | ❓ unknown – reports welcome |
| Online features (Steam login, achievements, cloud saves) | ❌ offline only |

Tested on: **iPad Pro M5 (12 GB), iPadOS 27.2.1**, app built by this setup on Windows 11.

---

## Requirements

### iPad

| | Minimum | Notes |
|---|---|---|
| **Chip** | **Apple M1** or newer | Tested on M5 only |
| **RAM** | **8 GB**, 12 GB or more recommended | The game uses about 6 GB. 8 GB iPads may close it when iPadOS needs memory. |
| **OS** | **iPadOS 17** or later | Tested on iPadOS 27.2.1 |
| **Free storage** | **~70 GB** | The game folder (~64 GB) is copied into the app, plus the shader cache |
| **Controller** | optional | Without one, an on-screen controller appears |

**Tested:** iPad Pro M5 (12 GB) only.
**Should work:** iPad Pro and iPad Air with M1 or newer. Slower chips will likely run below 30 fps in heavy scenes.
**Won't work:** iPads without an M-series chip, and iPhones (not enough memory; not tried).

### To build it

- A **Windows 10 or 11** PC (64-bit). No Mac, no Xcode and no Apple SDK needed.
- **God of War from Steam**, updated to the current version. The setup checks `GoW.exe` and stops if it's a different build.
- About **3 GB** free on the PC and an internet connection the first time. The setup downloads its own tools: LLVM
  (the compiler, ~900 MB once), rcodesign, the runtime pack (2 MB), and Python 3.13 if the PC has no Python 3.11 or newer
  (for your user only, into the setup's folder).
- 16 GB of RAM or more is best. The build uses every CPU core. A graphics card doesn't matter.

### An Apple account to sign it with

- **Free Apple ID**: should work with **AltStore 2.2+**, or **SideStore + GetMoreRam** (see [Free Apple ID](#free-apple-id)).
  The app has to be refreshed every 7 days.
- **Paid Apple Developer account** ($99/year): signs for a year, and gives both capabilities the setup asks for.

The game needs the **Increased Memory Limit** capability, with any account. Extended Virtual Addressing is paid-only and the
game can do without it, because Increased Memory Limit already gives the app the large address space it needs.

---

## Install

1. **Download** this repository (**Code > Download ZIP**) and unzip it, for example to `C:\GoWiPad`. Avoid folders that
   OneDrive syncs. (`git clone https://github.com/simipoB/gow-ipad-setup` works too.)
2. **Build the app:** double-click **`setup.bat`**. It shows each step:
   - **Python** – uses the PC's Python 3.11+, or installs Python 3.13 for your user only.
   - **LLVM** – downloads the compiler once and keeps only the compiler and linker (~200 MB).
   - **rcodesign** – writes the memory capability into the app.
   - **Runtime pack** – downloads the prebuilt iPad runtime from this repository's [Releases](../../releases).
   - **Finding God of War** – searches your Steam libraries; if it can't find the game, it asks for the `GodOfWar` folder.
   - **Building the app** – checks the game version, converts the game code (~1 minute), compiles it (a few minutes to
     half an hour, depending on the PC) and writes **`out\GoW.ipa`**.

   If it stops for any reason, run it again: it continues where it stopped.
3. **Install `out\GoW.ipa`** on the iPad with your signing tool (see [Free Apple ID](#free-apple-id)), or build it already
   signed with your own certificate: `setup.bat -P12 my.p12 -Profile my.mobileprovision`.
4. **Copy the game:** connect the iPad by USB, unlock it and double-click **`copy_to_ipad.bat`**. It finds the app, checks
   the free space and copies your `GodOfWar` folder (~64 GB) with progress and time left. If it's interrupted, run it again:
   files already copied are skipped. It needs the **Apple Devices** app (Microsoft Store) or iTunes on the PC; tap **Trust**
   on the iPad when it asks.
   Or copy the folder yourself with the Files app to *On My iPad → God of War → GodOfWar* (for example from a USB-C SSD).
5. **Play:** open **God of War**. The first start translates the game's shaders for Metal and takes longer, and the first
   minutes may stutter while more are translated. They're cached, so later starts and play are smooth.

### Setup options

Run these from a command prompt in the setup's folder.

| Option | What it does |
|---|---|
| `-GamePath "D:\SteamLibrary\steamapps\common\GodOfWar"` | use this game folder instead of searching for it |
| `-Jobs 4` | compile fewer files at once (slower, uses less memory) |
| `-P12 my.p12 -Profile my.mobileprovision` | sign with your own certificate and profile (add `-P12Password`, `-BundleId` if needed) |
| `-Pack gow-ipad-pack-<rev>.zip` | use this runtime pack instead of downloading it |
| `-OwnPython` | install the setup's own Python even if the PC has one |

`copy_to_ipad.bat --dry-run` only shows what would be copied.

### Free Apple ID

A free Apple ID can sign the app, with Apple's limits: the app stops opening after **7 days** until your signing tool
refreshes it, at most 3 sideloaded apps at a time, and 10 new App IDs a week. Refreshing or reinstalling with the same tool
and Apple ID keeps the game folder and your saves. Deleting the app deletes them.

A free account can't switch on *Increased Memory Limit* by itself, so the signing tool has to ask for it:

**AltStore** (2.2 or later)
1. Set up AltServer on the PC and AltStore on the iPad (AltStore's own guide for Windows).
2. In AltStore: *My Apps → +* → pick `GoW.ipa`. AltStore keeps the capability and refreshes the app over Wi-Fi while AltServer runs.

**SideStore**
1. Install `GoW.ipa` with SideStore (this creates its App ID on your account).
2. Install [GetMoreRam](https://github.com/hugeBlack/GetMoreRam), sign in with the **same** Apple ID → *App IDs* → *Refresh* →
   pick God of War's App ID → **Add Increased Memory Limit**.
3. Back in SideStore, **reinstall** God of War so it gets a profile with the capability. It stays on that App ID, so later
   refreshes keep it. Delete GetMoreRam afterwards to free its app slot.

**Sideloadly** is reported to drop the capability with a free account.

The first sideloaded app needs **Developer Mode** (Settings → Privacy & Security → Developer Mode, then restart), and with a
free account you trust your Apple ID under Settings → General → VPN & Device Management.

Check that it took: if the capability is missing, the app says so on start instead of starting the game. When it's there,
`mxw.log` has the line `ios: address space probe 12288 MiB: ok`. (These tools add your team ID to the app's bundle
identifier; that's fine, `copy_to_ipad.bat` finds the app by its name.)

---

## Using it

### Controls

- **Controllers:** Xbox, DualSense, DualShock 4 and MFi controllers work as on the PC, as Xbox-style pads. Rumble goes to the
  controller's haptics. A controller connected while the game runs is picked up, and the on-screen controller steps aside.
- **On-screen controller:** appears while no controller is connected. **Drag on the right side to look around.** Its layout has
  no Start and Back buttons: **tap with two fingers for Start**, **with three fingers for Back**.
- **Keyboard and mouse:** a connected keyboard (US layout) and mouse work with the game's PC controls.

### Frame rate and graphics

- **30 fps, locked**, with even frame pacing: every frame is shown for the same time, which feels smoother than an uneven 35–40.
- The iPad's **Settings app → God of War → Performance** has two modes, used the next time the game starts:
  - **Quality (30 fps)** – full resolution (1920 × 1322).
  - **Performance (40 fps)** – 1440 × 992 with FSR Performance.
- **Upscaling:** the game's DLSS option runs on Apple's **MetalFX**, so the game renders at about half the screen's size and
  MetalFX scales it up. The app switches DLSS on (Performance) by itself.
- **Heat control:** when the iPad gets warm, the render size drops (to 0.4 of the screen) so the frame rate holds, and comes
  back after 30 seconds of the iPad being cool again.

### Performance tips

- **Heat is the limit, not speed.** A cool M5 holds 30 fps even in the big fights; a hot one slows its GPU down. Take the iPad
  out of a thick case, don't charge it while playing, and keep it out of the sun.
- **Close other apps** before you play, especially on 8 GB iPads.
- Use **Performance mode** only if your iPad keeps up; on a warm iPad 30 fps is steadier.
- The first minutes after a fresh install stutter while shaders are translated. That's a one-time cost.

### Saves, settings and log – *Files → On My iPad → God of War*

| | |
|---|---|
| `GodOfWar/` | the game folder you copied (read in place) |
| `root/` | the game's saves and settings (its `C:\` drive). **Back it up before you delete the app.** |
| `env.txt` | your own settings, see below |
| `mxw.log`, `mxw.prev.log` | the log of this run and the one before – attach them to bug reports |

Translated shaders are kept in the app's cache, which iPadOS may clear when storage runs low (they're rebuilt).

### Options – `env.txt`

Create `env.txt` in the app's folder with `KEY=VALUE` lines. They override the app's defaults (the full list with explanations
is [`game/env.txt`](game/env.txt)). The Settings app's mode is applied first, so `env.txt` wins over it.

| Key | Effect |
|---|---|
| `MXW_FPS=30` | frame rate the app holds (`40`, `60`; `0` = no pacing) |
| `MXW_NGX=0` | use the game's own FSR instead of MetalFX for upscaling |
| `MXW_NGX_HEAT=0` | turn the heat control off (keep the full render size when warm) |
| `MXW_SCREEN_W=1440` | the width of the screen size the game sees (smaller = faster; the shape follows the iPad's) |
| `MXW_STRETCH=1` | fill the whole screen instead of keeping the game's shape with black bars |
| `MXW_INFLIGHT=1` | lower input latency (the CPU stays at most one frame ahead), may cost frame rate |
| `MXW_TOUCH=0` / `MXW_TOUCH=1` | never / always show the on-screen controller |
| `MXW_GFX_THREAD=0` | draw on the game's render thread instead of a thread of its own (slower in heavy scenes) |
| `MXW_QOS=0` | don't move the game's job threads to the efficiency cores (faster in bursts, warmer) |

---

## Updating

- **A new release of this setup:** download it (or `git pull`), run `setup.bat` again and install the new `out\GoW.ipa` over the
  old app with the same tool and Apple ID. The game folder and saves stay; no need to copy the game again.
- **Steam updates God of War:** the setup only accepts the `GoW.exe` builds it knows, because the iPad app depends on the exact
  code. After a game update it stops with a message until a release here supports the new build. The app already on your
  iPad keeps working with the files you copied.

---

## How it works

God of War on PC is a Windows x86-64 program using Direct3D 11. The iPad has a different CPU (arm64), no Windows and no
Direct3D, and it doesn't let apps generate code while they run (no JIT). So the game's code is converted **ahead of time, on
your PC**, and a runtime provides the parts of Windows the game expects:

**1. Lifting (`lifter/winlift.py`).** Reads `GoW.exe`, the DLLs the game ships (Bink video, the PlayStation-style libraries
the PC port uses) and Windows' own Visual C++ runtime DLLs from your PC, decodes their x86-64 machine code and writes it out
as C++ – about 160 files. Each x86 function becomes a C++ function working on the same registers and memory, including the
exception tables the game relies on. Switch tables, tail calls and the different shapes compilers produce are resolved here.

**2. Glue (`tools/gen_imports.py`, `tools/apply_hooks.py`).** Connects the ~590 Windows functions the game imports to the
runtime's own versions, and routes a few game functions (job-system waits, the DLSS calls) to faster or iPad-specific code.

**3. Compile and link (`tools/build.py`).** clang compiles the C++ for the iPad's arm64 CPU; ld64.lld links it with the
prebuilt **runtime pack** from the Releases page. The pack holds no game code: it's the runtime plus *link stubs* (the names
of the iPadOS libraries and functions the app uses, cut from Apple's SDK), so the PC needs no Apple SDK.

**4. The runtime (in the pack).**
- **Windows API:** files, threads, synchronization, memory, timers, the registry, COM, audio, input (XInput),
  Steamworks (offline) – the parts God of War calls, written for iPadOS.
- **Direct3D 11 → Metal:** the game's DXBC shaders are translated to Metal Shading Language and compiled on the iPad the first
  time they're seen, then cached; draw calls, resources and render passes map to Metal. A separate thread drives Metal so
  the game's render thread only records.
- **DLSS → MetalFX:** the game asks for NVIDIA's DLSS; the runtime answers with MetalFX's temporal upscaler.
- **iPad specifics:** the memory capability check at start, frame pacing for an even 30 fps, the heat control, the job
  threads on the efficiency cores (so the render thread keeps the performance cores), controllers / touch / keyboard as
  XInput and Windows input, and the app's folder as the game's `C:\` drive.

**5. The app.** `GoW.app` with the icon taken from your `GoW.exe`, the Settings page, the default settings, and the signature
with the memory capability – packed into `GoW.ipa`.

`MAINTAINING.md` is for people who make releases (runtime pack, supported game versions, what was tested).

**How it was made:** the lifter and runtime were developed on a PC and an M5 iPad Pro – lifting and running the game on the
PC first, then on the iPad with logs and frame timing – together with **Claude Code** (Anthropic's AI coding
agent), which did much of the analysis, debugging and implementation in long interactive sessions.

**License:** this repository (setup scripts, lifter, tools, `sysinc/` headers) and the runtime in the pack (built from
mxwin and mx11) are free software under the GNU General Public License, version 3 (GPL-3.0-only) – see `LICENSE`.
Copyright (C) 2026 SimipoB. Not covered: God of War and every file from it belong to Sony Interactive Entertainment; the
setup never downloads or ships them, and the `GoW.ipa` it builds contains your copy of the game – it's for your own iPad,
don't share it. The tools the setup downloads keep their own licenses (LLVM: Apache-2.0 with LLVM exception; rcodesign:
MPL-2.0; Python: PSF). The pack's `sdk/` link stubs are lists of iPadOS library and function names.

---

## Troubleshooting

| Message or symptom | What to do |
|---|---|
| `GoW.exe is not the build this setup supports` | Update the game in Steam and verify its files (Steam → God of War → Properties → Installed Files → Verify). If Steam has a newer update than this setup supports, wait for a new release here. |
| The setup can't find God of War | Paste the path of the `GodOfWar` folder when it asks, or use `-GamePath`. |
| `Python could not be installed` | Install Python 3.11 or newer from python.org yourself and run the setup again. |
| A download fails | Check the connection and run `setup.bat` again; finished downloads are kept. |
| `ucrtbase.dll not found` | Install the Microsoft Visual C++ 2015-2022 Redistributable (x64). |
| A file did not compile, or the PC runs out of memory | Run `setup.bat -Jobs 4`. |
| `the runtime pack does not match this setup` / `this setup needs ...` | Delete old `gow-ipad-pack-*.zip` files next to `setup.bat` and run it without `-Pack`; it downloads the right one. |
| `signing failed: incorrect password` with the right password | Your .p12 uses AES encryption, which rcodesign can't read. Export it again with legacy encryption (the setup prints the OpenSSL commands). |
| The app says it was installed without the "Increased Memory Limit" capability | Your signing tool dropped it. Install the app again as [Free Apple ID](#free-apple-id) describes. |
| The app says to copy the game's folder first | The `GodOfWar` folder must sit directly in the app's folder, with `GoW.exe` inside. |
| The app doesn't open, or closes right after starting | Free Apple ID: the 7 days may be over – refresh it in your signing tool. Otherwise look at `mxw.log`. |
| The game closes during play | Out of memory: close other apps (8 GB iPads especially). Attach `mxw.prev.log` when you report it. |
| Lower frame rate after a while | The iPad is hot (the log's `metal: pace` lines show late frames). See [Performance tips](#performance-tips). |
| `No iPad found over USB` (copy_to_ipad) | Use a data cable, unlock the iPad, tap *Trust*, and install the Apple Devices app (or iTunes). |
| `God of War is not installed on the iPad yet` (copy_to_ipad) | Install `out\GoW.ipa` first, then run `copy_to_ipad.bat` again. |

Look in `mxw.log` first: the app logs what it found and did at start (device, memory, capability check, game folder).
