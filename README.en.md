# ATVLoader

[Español](README.md) · **English**

[![Release](https://img.shields.io/github/v/release/WaPeR/ATVLoader?color=7b5cff&label=release)](https://github.com/WaPeR/ATVLoader/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ee6a8)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows-0078d4)](#requirements)
[![Rust](https://img.shields.io/badge/rust-1.5-dea584?logo=rust&logoColor=white)](#build-from-source)

Sideload tvOS apps to your Apple TV from Windows. **No Mac, no Xcode and no Python.**

<p align="center">
  <img src="docs/screenshot.en.png" width="72%" alt="ATVLoader 1.5: native two-column interface">
</p>

## What's new in 1.5 (native Rust port)

- **One native `ATVLoader.exe` (~10 MB)**: no Python, `pymobiledevice3`, external `zsign.exe` or external `wintun.dll`; `zsign` and `wintun` are embedded in the executable.
- mDNS discovery, RemotePairing pairing (PIN), RemotePairing + TLS-PSK + Wintun tunnel, RSD/RemoteXPC client and streaming installation (`StreamingZipConduit`) implemented in Rust.
- **egui/eframe interface** in Spanish and English (`ATVLOADER_LANG`), a `SESSION` card with the current session details and consistent buttons.
- Self-elevates through UAC on launch so it can create the Wintun interface.
- More reliable tunnel: filters host IPv4/multicast noise and sends an ICMPv6 keepalive so installing still works after some idle time.
- Everything runs locally: nothing is sent to external servers.

## Requirements

- 64-bit Windows 10/11.
- Apple TV on the same WiFi network as your PC.
- Your own `.p12` certificate and `.mobileprovision` profile (not included).
- Administrator rights are required for the tunnel: the app requests them automatically on launch.

## Usage

1. Download `ATVLoader_v1.5_Windows.zip` from [Releases](https://github.com/WaPeR/ATVLoader/releases) and extract `ATVLoader.exe`.
2. Run `ATVLoader.exe` and accept the UAC prompt.
3. Select the IPA and sign it with your `.p12` and `.mobileprovision`.
4. Under **Connect Apple TV**: **Scan** → select the device → **Pair** (enter the 6-digit PIN) → **Start Tunnel**.
5. Click **Install App** and wait for completion.

Signed IPAs are saved to `~/ATVLoader/`.

## Build from source

Requirements: stable Rust (MSVC), Windows SDK with `rc.exe` and `git`. See [rust/README.md](rust/README.md) for details.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --manifest-path rust\Cargo.toml
```

## Python 1.3 and Linux

The Python-based 1.3 source (including the community Linux support in `run-linux.sh`) remains in the repository and under the `1.3` tag. The Windows 1.5 release is the native Rust port and does not need those files.

## Credits

- Signing: [zsign](https://github.com/zhlynn/zsign) (MIT License).
- Wintun: [Wintun](https://www.wintun.net/) by WireGuard LLC (GPL-2.0).
- Protocols and reference: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL-3.0).
- UI, icon and fork changes: **WaPeR** (`Mod. by WaPeR` in the header).
- Linux support for the Python version: **SoyKhaler**.
- Original fork: [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).

## License

ATVLoader is distributed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE). Derivative distributions must keep the same license.
