# God of War on iPad: setup for Steam owners

This setup turns **your own Steam copy** of God of War (2018) into an iPad app. It runs on your Windows
PC, reads the game from your Steam folder, and builds `GoW.ipa`, which you then install on your iPad.

No part of the game is downloaded or included here. The game's code is converted on your PC from your
own files, and you copy the game's data to the iPad yourself. You need to own the game on Steam.

This is a fan project. It is not made, supported or endorsed by Sony Interactive Entertainment,
Santa Monica Studio, Valve or Apple.

## What you need

**PC**
- Windows 10 or 11 (64-bit)
- God of War installed through Steam, updated to the current Steam version. The setup checks `GoW.exe`
  and stops if it is a different build.
- About 3 GB of free space for the tools and the build, and an internet connection the first time.
  The setup downloads LLVM (about 900 MB) once. If the PC has no Python 3.11 or newer, it also installs
  Python 3.13 from python.org, for your user only, into the setup's `deps\python` folder.
- 16 GB of RAM or more is best. The build uses every CPU core and takes a few minutes to half an hour the first time.

**iPad**
- An iPad with an Apple M-series chip and iPadOS 17 or newer. The port was developed on an M5 iPad Pro;
  the game uses about 6 GB of memory, so iPads with 8 GB may close it.
- Enough free space for the game folder (the setup shows its size at the end).
- A game controller is best. Without one, an on-screen controller appears.

**Signing**
- iPadOS only runs apps signed for your device. Use a sideloading tool (for example Sideloadly or
  AltStore) or your own Apple developer certificate.
- The game needs two capabilities: **Increased Memory Limit** and **Extended Virtual Addressing**.
  The setup writes both into the app. Your Apple account and signing tool must keep them, or the app
  closes as soon as it starts. A paid Apple Developer account can turn both on for an App ID.

## Steps

1. Download this repository (Code > Download ZIP) and unzip it, for example to `C:\GoWiPad`. Avoid
   folders that OneDrive syncs.
2. Download `gow-ipad-pack-*.zip` from the [Releases](../../releases) page and put it next to
   `setup.bat`. Don't unzip it.
3. Double-click **`setup.bat`**. It:
   - sets up Python (installing it if needed) and downloads LLVM (the compiler) and rcodesign into `deps\`
   - finds God of War in your Steam library (if it can't, it asks for the folder)
   - checks the game version, converts the game code and compiles it for the iPad
   - writes **`out\GoW.ipa`**

   If it stops (closed window, power cut, error), run it again. It continues where it stopped.
4. Install `out\GoW.ipa` on the iPad with your signing tool.
   To sign with your own certificate instead, run
   `setup.bat -P12 my.p12 -Profile my.mobileprovision` (the profile must allow the two capabilities above).
5. Copy the game to the iPad: connect it by USB cable, unlock it, and double-click
   **`copy_to_ipad.bat`**. It copies your whole GodOfWar folder (about 64 GB) into the app, shows the
   progress, and checks the iPad's free space first. Keep the iPad unlocked and plugged in. If anything
   interrupts it, run it again: files already on the iPad are skipped. `copy_to_ipad.bat --dry-run` only
   shows what is missing. On Windows it needs Apple's USB driver: install the **Apple Devices** app from
   the Microsoft Store (or iTunes), and tap *Trust* on the iPad when it asks.

   You can also copy the folder by hand into *Files > On My iPad > God of War* (for example from a USB
   drive in the Files app). Keep the folder name `GodOfWar`.
6. Start the app. The first start translates the game's shaders for Metal and takes longer, and the
   first minutes may stutter while shaders compile. Later starts are faster.

## Playing

- **Frame rate.** The game runs at 30 fps by default. In the game's display settings, Windowed mode at
  **1440x992** runs at 40 fps (use FSR Performance with it). The iPad's Settings app also has a
  *God of War > Performance* switch that sets this up.
- **Saves and settings** stay in the app's folder (`root\`), next to the game folder. Back up that folder
  before you delete the app.
- **Advanced settings.** Put an `env.txt` file in the app's folder with `KEY=VALUE` lines. They override
  the app's defaults (`game\env.txt` in this repository lists them). The app writes its log to `mxw.log`
  in the same folder.

## Problems

| Message or symptom | What to do |
|---|---|
| `GoW.exe is not the build this setup supports` | Update the game in Steam and verify its files (Steam > God of War > Properties > Installed Files > Verify). If Steam has a newer update than this setup supports, wait for a new release here. |
| `Python could not be installed` | Install Python 3.11 or newer from python.org yourself, then run the setup again. |
| `ucrtbase.dll not found` | Install the Microsoft Visual C++ 2015-2022 Redistributable (x64). |
| A file did not compile, or the PC runs out of memory | Run `setup.bat -Jobs 4` to compile fewer files at once. |
| `signing failed: incorrect password` with the right password | Your .p12 uses AES encryption, which rcodesign can't read. Export it again with legacy encryption (the setup prints the OpenSSL commands). |
| The app closes right after it starts | Signing dropped the two capabilities (see *Signing*). Check `mxw.log` in the app's folder too. |
| `No iPad found over USB` (copy_to_ipad) | Use a data cable, unlock the iPad, tap *Trust*, and install the Apple Devices app (or iTunes) on the PC. |
| The app says it can't find the game | The `GodOfWar` folder must sit directly in the app's folder, with `GoW.exe` inside. |

## What the setup does

1. **Check.** Compares `GoW.exe` with the supported Steam build (SHA-256).
2. **Lift.** `lifter/winlift.py` converts the x86-64 machine code of `GoW.exe`, the DLLs the game ships
   (Bink, the PlayStation libraries) and Windows' Visual C++ runtime DLLs into C++.
3. **Glue.** Connects the game's Windows API imports to the runtime's own versions, and routes a few
   game functions to faster runtime code.
4. **Compile and link.** Compiles that C++ for the iPad's arm64 CPU with clang, and links it with the
   prebuilt runtime pack. The pack holds the mxwin runtime (Windows API, Direct3D 11 to Metal, audio,
   input, Steamworks offline) and link stubs, so you don't need a Mac or Apple's SDK.
5. **App.** Packs `GoW.app` with the game's icon (taken from `GoW.exe`) into `GoW.ipa`.

Everything happens in this folder: `deps\` holds the tools, `work\` the converted code, and `out\` the app.
Delete those three folders to start over.
