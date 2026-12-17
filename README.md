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
- iPadOS only runs apps signed for your device. A **free Apple ID** is enough (see
  [Free Apple ID](#free-apple-id)); a paid Apple Developer account or your own certificate works too.
- The game needs the **Increased Memory Limit** capability. The setup writes it into the app, together
  with Extended Virtual Addressing, which only paid accounts get and the game can do without. Your
  signing tool must keep Increased Memory Limit. If it drops it, the app says so when it starts.

## Steps

1. Download this repository (Code > Download ZIP) and unzip it, for example to `C:\GoWiPad`. Avoid
   folders that OneDrive syncs.
2. Nothing else to download: the setup fetches the runtime pack (`gow-ipad-pack-*.zip`, 2 MB) from the
   [Releases](../../releases) page itself. Without internet on that PC, download it there and put it
   next to `setup.bat` (don't unzip it).
3. Double-click **`setup.bat`**. It:
   - sets up Python (installing it if needed) and downloads LLVM (the compiler) and rcodesign into `deps\`
   - finds God of War in your Steam library (if it can't, it asks for the folder)
   - checks the game version, converts the game code and compiles it for the iPad
   - writes **`out\GoW.ipa`**

   If it stops (closed window, power cut, error), run it again. It continues where it stopped.
4. Install `out\GoW.ipa` on the iPad with your signing tool ([Free Apple ID](#free-apple-id) lists
   the ones that work). To sign with your own certificate instead, run
   `setup.bat -P12 my.p12 -Profile my.mobileprovision` (the profile must allow Increased Memory Limit).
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

## Free Apple ID

A free Apple ID can sign the app. Apple's limits for free accounts: the app stops opening after
**7 days** until your signing tool refreshes it, at most 3 sideloaded apps at a time, and 10 new App IDs
a week. Refreshing or reinstalling with the same tool and Apple ID keeps the game folder on the iPad;
deleting the app deletes it.

The signing tool must keep **Increased Memory Limit**. These are reported to keep it with a free account:

- **AltStore** (2.2 or later), with AltServer on the PC. It keeps the capability and refreshes the app
  over Wi-Fi while AltServer runs. Follow AltStore's guide for Windows to set it up, then open
  `GoW.ipa` in AltStore (*My Apps > +*).
- **SideStore**, plus a one-time fix with **GetMoreRam**: install `GoW.ipa` with SideStore, sideload
  GetMoreRam and sign in with the same Apple ID, open *App IDs*, tap *Refresh*, pick God of War's App
  ID, choose *Add Increased Memory Limit*, then install `GoW.ipa` from SideStore again. The capability
  stays on that App ID, so later refreshes keep it. Delete GetMoreRam afterwards to free its app slot.

**Sideloadly** is reported to drop the capability with a free account; the app then shows the
message below instead of starting the game.

The first time you start a sideloaded app, iPadOS asks for **Developer Mode** (Settings > Privacy &
Security > Developer Mode, then restart) and, for a free account, to trust your Apple ID under
Settings > General > VPN & Device Management.

These tools add your team ID to the app's bundle identifier. That is fine: `copy_to_ipad.bat` finds
the app by its name.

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
| The app says it was installed without the "Increased Memory Limit" capability | Your signing tool dropped it. Install the app again as [Free Apple ID](#free-apple-id) describes. |
| The app closes right after it starts | Check `mxw.log` in the app's folder. With a free Apple ID, make sure the 7 days haven't run out (refresh it in your signing tool). |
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
