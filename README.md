# God of War for M-series iPad

Hi! This repo sets up the **Steam version of God of War (2018)** to run natively on an **M-series
iPad**. You run one setup on your Windows PC, it builds the iPad app from **your own copy** of the game,
and you copy your game folder over. It's not an emulator or a streaming service: the game runs on the
iPad itself, on Metal.

I made and tested this on my **M5 iPad Pro (12 GB RAM)**, where it runs at a **locked 30 fps**. That's
the only Apple device I have, so I haven't been able to try other iPads or any iPhone. If you try it on
another device, please [open an issue](../../issues) with your iPad model, your iPadOS version and the
`mxw.log` file from the app's folder, whether it works or not. That's how I can find out how it runs
on other iPads.

**No part of the game is downloaded or included here.** The game's code is converted on your PC from your
own files, and the game's data is copied from your own Steam install. You need to own God of War on Steam.

## At a glance

| | |
|---|---|
| **Performance** | **Locked 30 fps** on an M5 iPad Pro (12 GB RAM). An optional 40 fps mode runs at 900p. |
| **Graphics** | Metal, with the game's DLSS path upscaled by Apple's MetalFX (about 960x660 → 1920x1322). The render size drops when the iPad gets warm and comes back when it cools. |
| **Controls** | Any controller the iPad supports (Xbox, PlayStation, MFi), with rumble. Without one, an on-screen controller appears. Keyboard and mouse work too. |
| **Saves** | Stored inside the app on the iPad. |
| **You need** | A Windows PC with God of War from Steam, an M-series iPad, and an Apple ID (a free one should be enough). |
| **Build time** | A few minutes on a recent PC, plus about 1 GB of tools downloaded once. |

## How it works

1. **On your PC**, `setup.bat` checks that your `GoW.exe` is the supported Steam build, converts the
   x86-64 code of the game and its libraries into C++, compiles that for the iPad's arm64 processor, and
   links it with a prebuilt runtime. The runtime provides the Windows functions the game calls,
   translates Direct3D 11 and its shaders to Metal, and handles sound, input and Steam (offline).
2. **On your iPad**, you install the app with a sideloading tool and copy the `GodOfWar` folder from
   your Steam library into it.
3. **The first start** translates the game's shaders for Metal and caches them, so later starts are
   faster.

You don't need a Mac, Xcode or Apple's SDK.

## What you need

**PC**
- Windows 10 or 11 (64-bit).
- God of War installed through Steam and updated to the current Steam version. The setup checks
  `GoW.exe` and stops if it's a different build.
- About 3 GB of free space for the tools and the build, and an internet connection the first time. The
  setup downloads LLVM (the compiler, about 900 MB) once. If the PC has no Python 3.11 or newer, it also
  installs Python 3.13 from python.org, for your user only, into the setup's `deps\python` folder.
- 16 GB of RAM or more is best. The build uses every CPU core. A graphics card doesn't matter.
- A USB cable for the iPad, if you use `copy_to_ipad.bat` to copy the game.

**iPad**
- An iPad with an Apple **M-series** chip (M1 or newer) and iPadOS 17 or newer. The port was made and
  tested on an **M5 iPad Pro with 12 GB of RAM** (iPadOS 27).
- The game uses about 6 GB of memory. iPads with 8 GB may close it; 12 GB or more is best.
- About 70 GB of free space: the game folder is about 64 GB, and the shader cache needs some room too.
- A game controller is best.

**Apple ID**
- iPadOS only runs apps signed for your device. A **free Apple ID** should be enough (see
  [Free Apple ID](#free-apple-id)). A paid Apple Developer account or your own certificate works too.
- The game needs the **Increased Memory Limit** capability. The setup writes it into the app, together
  with Extended Virtual Addressing, which only paid accounts get and the game can do without. Your
  signing tool must keep Increased Memory Limit. If it drops it, the app tells you when it starts.

## Quick start

1. Download this repository (**Code > Download ZIP**) and unzip it, for example to `C:\GoWiPad`.
2. Double-click **`setup.bat`** and wait for `out\GoW.ipa`.
3. Install `out\GoW.ipa` on the iPad with **AltStore** or **SideStore** (see [Free Apple ID](#free-apple-id)).
4. Connect the iPad by USB and double-click **`copy_to_ipad.bat`** to copy the game.
5. Start **God of War** on the iPad.

The sections below go through each step.

## Step by step

### 1. Download the setup

Download this repository (**Code > Download ZIP**) and unzip it, for example to `C:\GoWiPad`. Avoid
folders that OneDrive syncs, and keep at least 3 GB free on that drive. If you use git, `git clone`
works too.

### 2. Build the app

Double-click **`setup.bat`**. A window opens and shows each step:

- **Python**: uses the PC's Python 3.11 or newer, or installs Python 3.13 for your user only.
- **LLVM**: downloads the compiler once and keeps only the compiler and linker (about 200 MB).
- **rcodesign**: the tool that writes the capabilities into the app.
- **Runtime pack**: downloads the prebuilt iPad runtime (2 MB) from this repository's
  [Releases](../../releases).
- **Finding God of War**: looks through your Steam libraries. If it can't find the game, it asks you
  to paste the path of the `GodOfWar` folder (the one that holds `GoW.exe`).
- **Building the app**: checks the game version, converts the game code (about a minute), compiles it
  (a few minutes to half an hour, depending on the PC) and writes **`out\GoW.ipa`**.

If it stops for any reason (closed window, power cut, error), run it again. It continues where it
stopped. Without internet on that PC, download `gow-ipad-pack-*.zip` from the Releases page yourself
and put it next to `setup.bat` (don't unzip it).

Options (run them from a command prompt in the setup's folder):

| Option | What it does |
|---|---|
| `setup.bat -GamePath "D:\SteamLibrary\steamapps\common\GodOfWar"` | Use this game folder instead of searching for it. |
| `setup.bat -Jobs 4` | Compile fewer files at once (slower, uses less memory). |
| `setup.bat -P12 my.p12 -Profile my.mobileprovision` | Sign with your own certificate and profile. You may also need `-P12Password` and `-BundleId`. |

### 3. Install the app on the iPad

Install `out\GoW.ipa` with your signing tool. With a free Apple ID, use one of the tools in
[Free Apple ID](#free-apple-id): they keep the memory capability the game needs. With your own
certificate (`-P12` above), the app is already signed for your devices.

### 4. Copy the game to the iPad

Connect the iPad by USB cable, unlock it, and double-click **`copy_to_ipad.bat`**. It:

- finds the God of War app on the iPad,
- checks that the iPad has enough free space,
- copies your whole `GodOfWar` folder (about 64 GB) into the app and shows the progress and the time left.

Keep the iPad unlocked and plugged in while it copies. If anything interrupts it, run it again: files
already on the iPad are skipped. `copy_to_ipad.bat --dry-run` only shows what is missing.

On Windows it needs Apple's USB driver: install the **Apple Devices** app from the Microsoft Store (or
iTunes), and tap **Trust** on the iPad when it asks. The first run installs the copy tool into the
setup's folder (about 300 MB).

You can also copy the folder by hand into **Files > On My iPad > God of War**, for example from a USB
drive or an SSD in the Files app. Keep the folder name `GodOfWar`.

### 5. Start the game

Start **God of War** from the Home Screen. The first start translates the game's shaders for Metal
and takes longer, and the first minutes of play may stutter while more shaders are translated. They are
cached, so later starts and later play are smooth.

## Free Apple ID

A free Apple ID can sign the app. Apple's limits for free accounts: the app stops opening after
**7 days** until your signing tool refreshes it, at most 3 sideloaded apps at a time, and 10 new App IDs
a week. Refreshing or reinstalling with the same tool and Apple ID keeps the game folder and your saves
on the iPad. Deleting the app deletes them.

The signing tool must keep **Increased Memory Limit**. These tools are reported to keep it with a free account:

- **AltStore** (2.2 or later), with AltServer on the PC. It keeps the capability and refreshes the app
  over Wi-Fi while AltServer runs. Follow AltStore's guide for Windows to set it up, then open
  `GoW.ipa` in AltStore (*My Apps > +*).
- **SideStore**, plus a one-time fix with **GetMoreRam**: install `GoW.ipa` with SideStore, sideload
  GetMoreRam and sign in with the same Apple ID, open *App IDs*, tap *Refresh*, pick God of War's App
  ID, choose *Add Increased Memory Limit*, then install `GoW.ipa` from SideStore again. The capability
  stays on that App ID, so later refreshes keep it. Delete GetMoreRam afterwards to free its app slot.

**Sideloadly** is reported to drop the capability with a free account. The app then shows a message
instead of starting the game.

The first time you start a sideloaded app, iPadOS asks for **Developer Mode** (Settings > Privacy &
Security > Developer Mode, then restart) and, with a free account, asks you to trust your Apple ID
under Settings > General > VPN & Device Management.

These tools add your team ID to the app's bundle identifier. That's fine: `copy_to_ipad.bat` finds
the app by its name.

## Playing

### Controls

- **Controller.** Xbox, PlayStation and other controllers the iPad supports work as they do on PC, with
  rumble through the controller's haptics. Connect it in the iPad's Bluetooth settings before or while
  the game runs.
- **Touch.** Without a controller, Apple's on-screen controller appears. Drag on the right side to look
  around. Tap with **two fingers** for Start and with **three fingers** for Back (the on-screen controller has no buttons for them).
- **Keyboard and mouse.** A connected keyboard and mouse work with the game's PC controls.

### Frame rate and graphics

- The game runs at a **locked 30 fps** with even frame pacing. On the M5 iPad Pro it holds this in
  gameplay, including big fights.
- The iPad's **Settings app** has a *God of War > Performance* page with two modes. They take effect the
  next time the game starts:
  - **Quality (30 fps)**: full resolution.
  - **Performance (40 fps)**: 1440x992 (900p class) with FSR Performance.
- Upscaling uses **MetalFX** through the game's DLSS setting. When the iPad gets warm, the render size
  drops to keep the frame rate, and it comes back after the iPad has been cool for 30 seconds.

### Saves, settings and log

- **Saves and game settings** stay in the app's folder (*Files > On My iPad > God of War > `root`*),
  next to the game folder. Back up the `root` folder before you delete the app.
- **Advanced settings.** Put an `env.txt` file in the app's folder with `KEY=VALUE` lines. They
  override the app's defaults; `game\env.txt` in this repository lists them with explanations.
- **Log.** The app writes `mxw.log` (this run) and `mxw.prev.log` (the run before) to its folder.
  Attach them when you report a problem.

## Updating

- **A new release of this setup**: download it (or `git pull`), run `setup.bat` again, and install the
  new `out\GoW.ipa` over the old app with the same tool and Apple ID. The game folder and your saves
  stay; you don't need to copy the game again.
- **Steam updates God of War**: the setup only accepts the `GoW.exe` builds it knows, because the iPad
  app depends on the exact code. After a game update, it stops with a message until a release here
  supports the new build. The app already on your iPad keeps working with the game files you copied.

## FAQ

**Do I need a Mac?** No. Everything runs on Windows, and the iPad app is signed by your sideloading tool.

**Is anything from the game downloaded?** No. The setup only converts files from your own Steam install.
The runtime pack it downloads holds no game code or data.

**Does it work on iPhone or on iPads without an M-series chip?** It hasn't been tested on them. The game
needs about 6 GB of memory, which rules out most of them.

**Is it an emulator?** No. The game's x86-64 code is converted ahead of time into native arm64 code, and
Direct3D 11 is translated to Metal.

**Does Steam need to run, or do achievements work?** Steam runs offline inside the app: no Steam login,
achievements or cloud saves on the iPad.

**Can I uninstall the game on the PC afterwards?** Yes. The iPad has its own copy. You need it on the PC
again only to rebuild the app, for example for a new release.

## Problems

| Message or symptom | What to do |
|---|---|
| `GoW.exe is not the build this setup supports` | Update the game in Steam and verify its files (Steam > God of War > Properties > Installed Files > Verify). If Steam has a newer update than this setup supports, wait for a new release here. |
| The setup can't find God of War | Paste the path of the `GodOfWar` folder when it asks, or run `setup.bat -GamePath "<folder>"`. |
| `Python could not be installed` | Install Python 3.11 or newer from python.org yourself, then run the setup again. |
| A download fails | Check the internet connection and run `setup.bat` again; finished downloads are kept. |
| `ucrtbase.dll not found` | Install the Microsoft Visual C++ 2015-2022 Redistributable (x64). |
| A file did not compile, or the PC runs out of memory | Run `setup.bat -Jobs 4` to compile fewer files at once. |
| `the runtime pack does not match this setup` or `this setup needs ...` | Delete old `gow-ipad-pack-*.zip` files next to `setup.bat` and run the setup without `-Pack`; it downloads the right one. |
| `signing failed: incorrect password` with the right password | Your .p12 uses AES encryption, which rcodesign can't read. Export it again with legacy encryption (the setup prints the OpenSSL commands). |
| The app says it was installed without the "Increased Memory Limit" capability | Your signing tool dropped it. Install the app again as [Free Apple ID](#free-apple-id) describes. |
| The app says to copy the game's folder first | The `GodOfWar` folder must sit directly in the app's folder (*Files > On My iPad > God of War*), with `GoW.exe` inside. |
| The app doesn't open, or closes right after it starts | With a free Apple ID, the 7 days may be over: refresh it in your signing tool. Otherwise check `mxw.log` in the app's folder. |
| The game closes during play | The iPad ran out of memory. Close other apps; on 8 GB iPads this can keep happening. Attach `mxw.prev.log` when you report it. |
| `No iPad found over USB` (copy_to_ipad) | Use a data cable, unlock the iPad, tap *Trust*, and install the Apple Devices app (or iTunes) on the PC. |
| `God of War is not installed on the iPad yet` (copy_to_ipad) | Install `out\GoW.ipa` first, then run `copy_to_ipad.bat` again. |

## What the setup does

1. **Check.** Compares `GoW.exe` with the supported Steam build (SHA-256).
2. **Lift.** `lifter/winlift.py` converts the x86-64 machine code of `GoW.exe`, the DLLs the game ships
   (Bink, the PlayStation libraries) and Windows' Visual C++ runtime DLLs into C++.
3. **Glue.** Connects the game's Windows API imports to the runtime's own versions, and routes a few
   game functions to faster runtime code.
4. **Compile and link.** Compiles that C++ for the iPad's arm64 CPU with clang, and links it with the
   prebuilt runtime pack. The pack holds the runtime (Windows API, Direct3D 11 to Metal, audio, input,
   Steamworks offline) and link stubs, so you don't need a Mac or Apple's SDK.
5. **App.** Packs `GoW.app` with the game's icon (taken from `GoW.exe`) into `GoW.ipa`, with the
   capabilities the game needs.

Everything happens in this folder: `deps\` holds the tools, `work\` the converted code, and `out\` the
app. Delete those three folders to start over. `MAINTAINING.md` is for people who make releases.

## Legal

This is a fan project. It is not made, supported or endorsed by Sony Interactive Entertainment, Santa
Monica Studio, Valve or Apple. God of War is a trademark of Sony Interactive Entertainment. This
repository contains no game code or data; you need your own legally bought copy of the game on Steam.
