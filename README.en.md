# ATVLoader

[Español](README.md) · **English**

[![Release](https://img.shields.io/github/v/release/WaPeR/ATVLoader?color=7b5cff&label=release)](https://github.com/WaPeR/ATVLoader/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ee6a8)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078d4)](#requirements-on-windows)
[![Python](https://img.shields.io/badge/python-3.10%2B-ffb020)](#requirements-on-windows)

Sideload tvOS apps to your Apple TV from Windows or Linux. **No Mac, no Xcode.**

<p align="center">
  <img src="docs/screenshot.en.png" width="72%" alt="ATVLoader: steps 1-2 on the left, 3-4 and the log on the right">
</p>

## Features

- Two-column desktop UI (steps and log always in view), with dependency status (`zsign`, `pymobiledevice3`, admin) and visible progress.
- **UI in your language**: Spanish when the system is in Spanish, English for every other language. You can force it with `ATVLOADER_LANG=es` or `ATVLOADER_LANG=en`.
- IPA signing with [zsign](https://github.com/zhlynn/zsign).
- Discovers your Apple TV over Bonjour and pairs it with the on-screen PIN.
- Opens the tunnel with `pymobiledevice3` and installs the signed app.
- **Automatic pairing-record repair**: if the tunnel fails because the record predates `altIRK`, it removes only the outdated records, asks for the PIN and retries automatically.
- Real timeouts for tunnel and install, so a silent child process can no longer hang the app.
- Rotating log at `%USERPROFILE%\ATVLoader\logs\atvloader.log`.
- Everything runs locally: nothing is sent to external servers.

## Requirements on Windows

- Windows 10/11
- Python 3.10+ (https://python.org — **check "Add to PATH"** during install)
- **zsign.exe** — the signing binary. Download `zsign-windows-x64.zip` from
  [zhlynn/zsign releases](https://github.com/zhlynn/zsign/releases) and put
  `zsign.exe` next to `ATVLoader.exe` (or in a `bin` folder beside it).
- **Microsoft C++ Build Tools** — required for compiling some Python dependencies
  - Download from https://visualstudio.microsoft.com/visual-cpp-build-tools/
  - During install, select **"Desktop development with C++"**
- Apple TV on the same WiFi network as your PC
- **Your own signing certificate (.p12) and provisioning profile (.mobileprovision)** — see below

## ⚠️ You Need Your Own Certificate

ATVLoader does **not** include a signing certificate. You must provide:

| Item | What it is | Where to get it |
|------|-----------|----------------|
| tvOS .ipa | The app you want to install | Build one or obtain a decrypted IPA |
| .p12 certificate | Your Apple signing identity | [Apple Developer Portal](https://developer.apple.com) ($99/yr) or a signing service |
| .mobileprovision | Provisioning profile linked to your cert + Apple TV UDID | Apple Developer Portal — register your Apple TV's UDID first |

Without a paid Apple Developer account (or equivalent signing service), you cannot sign apps.

## First Time Setup

1. Install Python 3.10+ and Microsoft C++ Build Tools (see Requirements above)
2. Download the release zip and extract to a folder
3. Run `SETUP_DEPS.bat` (installs pymobiledevice3 and other dependencies)

## Usage on Windows

1. **Run ATVLoader.exe as Administrator** (right-click → Run as administrator)
   - ⚠️ Admin is **required** for the tunnel step — it will fail otherwise
2. **Select IPA** — pick your tvOS app file
3. **Sign** — load your .p12 certificate + provisioning profile, enter password if any, click Sign
4. **Connect Apple TV:**
   - Click **Scan** to find your Apple TV on the network
   - Select it from the dropdown
   - Click **Pair** — **you need to pair every session** (enter the 6-digit PIN from your TV). Re-pairing overwrites the old one, no duplicates.
   - Click **Start Tunnel** (requires admin privileges) — automatically retries up to 3 times if it fails
5. **Install** — pushes the signed app to your Apple TV

## Linux

1. Install Python 3.10+, Tkinter, virtual environment support, and `sudo`. On Debian/Ubuntu:

   ```sh
   sudo apt install python3 python3-venv python3-tk sudo
   ```

2. Install a native [zsign](https://github.com/zhlynn/zsign) build on your `PATH`, or copy the executable to `bin/zsign` inside the repository and make it executable (`chmod +x bin/zsign`).
3. From a terminal in your desktop session, run:

   ```sh
   ./run-linux.sh
   ```

The launcher creates `.venv` and installs Python dependencies on first run and whenever `requirements.txt` changes. When you click **Start Tunnel**, `sudo` may prompt for your password in that terminal. The tunnel requires the system TUN device (`/dev/net/tun`). The GUI, pairing, signing, and installation run as your regular user. The signed IPA and log are saved under `~/ATVLoader/`.

## Troubleshooting

### QUIC Protocol Error during tunnel
The tunnel auto-retries up to 3 times, but if it still fails:
1. Make sure you are running ATVLoader **as Administrator**
2. Re-scan for your Apple TV (it changes ports frequently)
3. Re-pair the device (click Pair again — you should do this every session anyway)
4. Then try Start Tunnel again
5. If it persists, restart both your PC and Apple TV, and make sure they're on the same network

### Outdated pairing record / "Device is not connected"
Newer pymobiledevice3 versions store an `altIRK` in the remote pairing record. If the
record was created by an older version, the tunnel fails with:

`RemotePairing record ... predates altIRK recording` followed by `Device is not connected`.

ATVLoader detects this during the tunnel step and repairs it automatically: it removes
only the outdated records (those missing `peer_alt_irk`, valid pairings are kept), asks
you to pair again (enter the PIN shown on the TV) and retries the tunnel.

If it still fails, clear it manually and pair again:

```bat
python -m pymobiledevice3 remote pair
python -m pymobiledevice3 bonjour remotepairing-manual-pairing
```

### Tunnel times out / fails
- You **must** run as Administrator
- Ensure your firewall isn't blocking Python or pymobiledevice3
- Try disabling VPN if you have one active

### Apple TV not found during Scan
- Verify Apple TV and PC are on the same WiFi/subnet
- On Apple TV: Settings → Remotes and Devices → Remote App and Devices (must be enabled)
- Try increasing scan timeout or scanning again

### Pairing fails
- Make sure you enter the PIN promptly when it appears on the TV
- If pairing keeps failing, unpair from Apple TV settings and try again

### Logs
If something fails, check the log file for details:
`%USERPROFILE%\ATVLoader\logs\atvloader.log`

## Notes

- **Pair every session** — the Apple TV connection is not persistent. Each time you open ATVLoader: Scan → Pair → Tunnel → Install. Re-pairing just overwrites the old one, it won't cause issues.
- The tunnel has auto-retry (up to 3 attempts) — if it fails, it will kill stale processes and try again automatically
- Everything runs locally — no data is sent to external servers
- Signed IPAs are saved to `~/ATVLoader/` by default

## Credits

- Signing: [zsign](https://github.com/zhlynn/zsign) (MIT License)
- Device communication: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL 3.0)
- UI, icon and fork changes: **WaPeR** (`Mod. by WaPeR` in the header)

## License

ATVLoader is distributed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).
This project links against GPL-3.0 code (pymobiledevice3), so derivative distributions must keep the same license.

This repository is a fork of [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).
