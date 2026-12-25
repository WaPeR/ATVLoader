# ATVLoader

**Español** · [English](README.en.md)

[![Release](https://img.shields.io/github/v/release/WaPeR/ATVLoader?color=7b5cff&label=release)](https://github.com/WaPeR/ATVLoader/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ee6a8)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows-0078d4)](#requisitos)
[![Rust](https://img.shields.io/badge/rust-1.5-dea584?logo=rust&logoColor=white)](#compilar-desde-fuente)

Instala apps de tvOS en tu Apple TV desde Windows. **Sin Mac, sin Xcode y sin Python.**

<p align="center">
  <img src="docs/screenshot.png" width="72%" alt="ATVLoader 1.5: interfaz nativa en dos columnas">
</p>

## Novedades de la versión 1.5 (puerto nativo en Rust)

- **Un único `ATVLoader.exe` nativo (~10 MB)**: ya no necesita Python, `pymobiledevice3`, `zsign.exe` externo ni `wintun.dll` externo; `zsign` y `wintun` van incrustados en el ejecutable.
- Descubrimiento mDNS, emparejamiento RemotePairing (PIN), túnel RemotePairing + TLS-PSK + Wintun, cliente RSD/RemoteXPC e instalación streaming (`StreamingZipConduit`) implementados en Rust.
- **Interfaz egui/eframe** bilingüe (ES/EN con `ATVLOADER_LANG`), tarjeta `SESIÓN` con el estado de la sesión y botones coherentes.
- Se auto-eleva por UAC al arrancar para poder crear la interfaz Wintun.
- Túnel más estable: filtra el ruido IPv4/multicast del host y envía un keepalive ICMPv6 para que la instalación siga funcionando aunque tarde en lanzarse.
- Todo se ejecuta en local: no se envía nada a servidores externos.

## Requisitos

- Windows 10/11 de 64 bits.
- Apple TV en la misma red WiFi que el PC.
- Tu propio certificado `.p12` y perfil `.mobileprovision` (no incluidos).
- Para el túnel hacen falta permisos de administrador: la app los pide automáticamente al arrancar.

## Uso

1. Descarga `ATVLoader_v1.5_Windows.zip` desde [Releases](https://github.com/WaPeR/ATVLoader/releases) y extrae `ATVLoader.exe`.
2. Ejecuta `ATVLoader.exe` y acepta el aviso de UAC.
3. Selecciona la IPA y fírmala con tu `.p12` y tu `.mobileprovision`.
4. En **Conecta el Apple TV**: **Escanear** → selecciona el dispositivo → **Emparejar** (introduce el PIN de 6 dígitos) → **Iniciar túnel**.
5. Pulsa **Instalar app** y espera a que termine.

Las IPAs firmadas se guardan en `~/ATVLoader/`.

## Compilar desde fuente

Requisitos: Rust estable (MSVC), Windows SDK con `rc.exe` y `git`. Detalles en [rust/README.md](rust/README.md).

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --manifest-path rust\Cargo.toml
```

## Versión Python 1.3 y Linux

El código de la versión 1.3 basada en Python (con el soporte para Linux añadido por la comunidad en `run-linux.sh`) sigue en el repositorio y en el tag `1.3`. La versión 1.5 para Windows es el puerto nativo en Rust y no necesita esos archivos.

## Créditos

- Firma: [zsign](https://github.com/zhlynn/zsign) (licencia MIT).
- Wintun: [Wintun](https://www.wintun.net/) de WireGuard LLC (GPL-2.0).
- Protocolos y referencia: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL-3.0).
- Interfaz, icono y ajustes de este fork: **WaPeR** (`Mod. por WaPeR` en la cabecera).
- Soporte Linux de la versión Python: **SoyKhaler**.
- Fork original: [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).

## Licencia

ATVLoader se distribuye bajo la **GNU General Public License v3.0** — ver [LICENSE](LICENSE). Las distribuciones derivadas deben mantener la misma licencia.
