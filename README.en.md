<p align="center">
  <img src="assets/icon.png" alt="ATVLoader icon" width="96" height="96">
</p>

<h1 align="center">ATVLoader</h1>

<p align="center"><strong>Sideload tvOS apps to your Apple TV from Windows.</strong><br>No Mac, no Xcode and no Python.</p>

<p align="center">
  <a href="https://github.com/WaPeR/ATVLoader/releases"><img src="https://img.shields.io/github/v/release/WaPeR/ATVLoader?style=flat-square&amp;color=7b5cff&amp;label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-2ee6a8?style=flat-square" alt="License: GPL-3.0"></a>
  <a href="#requirements"><img src="https://img.shields.io/badge/platform-Windows-0078d4?style=flat-square" alt="Platform: Windows"></a>
  <a href="#development"><img src="https://img.shields.io/badge/built%20with-Rust-dea584?style=flat-square&amp;logo=rust&amp;logoColor=white" alt="Built with Rust"></a>
</p>

<p align="center"><a href="README.md">Español</a> · <strong>English</strong></p>

## Screenshots

<p align="center">
  <img src="docs/screenshot.en.png" width="78%" alt="ATVLoader 1.5: native two-column interface">
</p>

<p align="center"><em>ATVLoader 1.5 on Windows: native two-column interface.</em></p>

## What it is

ATVLoader installs tvOS apps (`.ipa`) on your Apple TV from a Windows PC: it signs the app with your own certificate and provisioning profile and sends it over the local network through a RemotePairing tunnel. **No Mac, no Xcode and no Python.**

Version **1.5** is a native **Rust** port with an **egui/eframe** interface. Everything runs locally and nothing is sent to external servers.

## Features

- **One native `ATVLoader.exe` (~10 MB)**: no Python, `pymobiledevice3`, external `zsign.exe` or external `wintun.dll`; `zsign` and `wintun` are embedded in the executable.
- **Discovery and pairing**: mDNS discovery and RemotePairing pairing (6-digit PIN).
- **Tunnel and RSD/RemoteXPC client in Rust**: RemotePairing + TLS-PSK + Wintun tunnel, RSD/RemoteXPC client and streaming installation (`StreamingZipConduit`) implemented in Rust.
- **More reliable tunnel**: filters host IPv4/multicast noise and sends an ICMPv6 keepalive so installing still works after some idle time.
- **Bilingual egui/eframe interface** (ES/EN with `ATVLOADER_LANG`), with a `SESSION` card showing the session status and consistent buttons.
- **UAC self-elevation** on launch so it can create the Wintun interface.
- **Everything local**: nothing is sent to external servers; signed IPAs are saved to `~/ATVLoader/`.

## Requirements

- 64-bit Windows 10/11.
- Apple TV on the same WiFi network as your PC.
- Your own `.p12` certificate and `.mobileprovision` profile (not included).
- Administrator rights are required for the tunnel: the app requests them automatically on launch.

## Installation

1. Download `ATVLoader_v1.5_Windows.zip` from [Releases](https://github.com/WaPeR/ATVLoader/releases) and extract `ATVLoader.exe`.
2. Run `ATVLoader.exe` and accept the UAC prompt.

## Usage

1. Under **Prepare the app → 1. Select IPA**, choose the IPA file with **Browse**.
2. Under **2. Sign the app**, fill in **Certificate (.p12)**, **Password** (leave blank if none), **Provisioning profile** and **Bundle ID** (optional), then click **Sign IPA**.
3. Under **3. Connect Apple TV**: click **1. Scan**, select the device, click **2. Pair** (enter the 6-digit PIN shown on the Apple TV) and then **3. Start Tunnel**.
4. Under **4. Install to Apple TV**, click **Install App** and wait for completion.

Signed IPAs are saved to `~/ATVLoader/`.

## Privacy and security

- **Everything local**: pairing, tunneling and installation happen on your network; nothing is sent to external servers.
- **No accounts or cloud**: you only need your `.p12` certificate and `.mobileprovision` profile; signed IPAs are saved to `~/ATVLoader/`.

## Development

### Build from source

Requirements: stable Rust (MSVC), Windows SDK with `rc.exe` and `git`. See [rust/README.md](rust/README.md) for details.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --manifest-path rust\Cargo.toml
```

### Python 1.3 and Linux

The Python-based 1.3 source (including the community Linux support in `run-linux.sh`) remains in the repository and under the `1.3` tag. The Windows 1.5 release is the native Rust port and does not need those files.

## Credits

- Signing: [zsign](https://github.com/zhlynn/zsign) (MIT License).
- Wintun: [Wintun](https://www.wintun.net/) by WireGuard LLC (GPL-2.0).
- Protocols and reference: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL-3.0).
- UI, icon and fork changes: **WaPeR**.
- Linux support for the Python version: **SoyKhaler**.
- Original fork: [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).

## License

ATVLoader is distributed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE). Derivative distributions must keep the same license.
