<p align="center">
  <img src="assets/icon.png" alt="Icono de ATVLoader" width="96" height="96">
</p>

<h1 align="center">ATVLoader</h1>

<p align="center"><strong>Instala apps de tvOS en tu Apple TV desde Windows.</strong><br>Sin Mac, sin Xcode y sin Python.</p>

<p align="center">
  <a href="https://github.com/WaPeR/ATVLoader/releases"><img src="https://img.shields.io/github/v/release/WaPeR/ATVLoader?style=flat-square&amp;color=7b5cff&amp;label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-2ee6a8?style=flat-square" alt="Licencia: GPL-3.0"></a>
  <a href="#requisitos"><img src="https://img.shields.io/badge/platform-Windows-0078d4?style=flat-square" alt="Plataforma: Windows"></a>
  <a href="#desarrollo"><img src="https://img.shields.io/badge/built%20with-Rust-dea584?style=flat-square&amp;logo=rust&amp;logoColor=white" alt="Hecho con Rust"></a>
</p>

<p align="center"><strong>Español</strong> · <a href="README.en.md">English</a></p>

## Capturas

<p align="center">
  <img src="docs/screenshot.png" width="78%" alt="ATVLoader 1.5: interfaz nativa en dos columnas">
</p>

<p align="center"><em>ATVLoader 1.5 en Windows: interfaz nativa en dos columnas.</em></p>

## Qué es

ATVLoader instala apps de tvOS (`.ipa`) en tu Apple TV desde un PC con Windows: firma la app con tu propio certificado y perfil de aprovisionamiento y la envía por la red local mediante un túnel RemotePairing. **Sin Mac, sin Xcode y sin Python.**

La versión **1.5** es un port nativo en **Rust** con interfaz **egui/eframe**. Todo se ejecuta en local y no se envía nada a servidores externos.

## Características

- **Un único `ATVLoader.exe` nativo (~10 MB)**: ya no necesita Python, `pymobiledevice3`, `zsign.exe` externo ni `wintun.dll` externo; `zsign` y `wintun` van incrustados en el ejecutable.
- **Descubrimiento y emparejamiento**: descubrimiento mDNS y emparejamiento RemotePairing (PIN de 6 dígitos).
- **Túnel y cliente RSD/RemoteXPC en Rust**: túnel RemotePairing + TLS-PSK + Wintun, cliente RSD/RemoteXPC e instalación streaming (`StreamingZipConduit`) implementados en Rust.
- **Túnel más estable**: filtra el ruido IPv4/multicast del host y envía un keepalive ICMPv6 para que la instalación siga funcionando aunque tarde en lanzarse.
- **Interfaz egui/eframe bilingüe** (ES/EN con `ATVLOADER_LANG`), con tarjeta `SESIÓN` para ver el estado de la sesión y botones coherentes.
- **Auto-elevación por UAC** al arrancar para poder crear la interfaz Wintun.
- **Todo en local**: no se envía nada a servidores externos; las IPAs firmadas se guardan en `~/ATVLoader/`.

## Requisitos

- Windows 10/11 de 64 bits.
- Apple TV en la misma red WiFi que el PC.
- Tu propio certificado `.p12` y perfil `.mobileprovision` (no incluidos).
- Para el túnel hacen falta permisos de administrador: la app los pide automáticamente al arrancar.

## Instalación

1. Descarga `ATVLoader_v1.5_Windows.zip` desde [Releases](https://github.com/WaPeR/ATVLoader/releases) y extrae `ATVLoader.exe`.
2. Ejecuta `ATVLoader.exe` y acepta el aviso de UAC.

## Uso

1. En **Prepara la app → 1. Selecciona la IPA**, elige el archivo IPA con **Examinar**.
2. En **2. Firma la app**, rellena **Certificado (.p12)**, **Contraseña** (déjala vacía si no tiene), **Perfil de aprovisionamiento** e **ID del bundle** (opcional), y pulsa **Firmar IPA**.
3. En **3. Conecta el Apple TV**: pulsa **1. Escanear**, selecciona el dispositivo, pulsa **2. Emparejar** (introduce el PIN de 6 dígitos que aparece en el Apple TV) y luego **3. Iniciar túnel**.
4. En **4. Instala en el Apple TV**, pulsa **Instalar app** y espera a que termine.

Las IPAs firmadas se guardan en `~/ATVLoader/`.

## Privacidad y seguridad

- **Todo en local**: el emparejamiento, el túnel y la instalación ocurren en tu red; no se envía nada a servidores externos.
- **Sin cuentas ni nube**: solo necesitas tu certificado `.p12` y tu perfil `.mobileprovision`; las IPAs firmadas se guardan en `~/ATVLoader/`.

## Desarrollo

### Compilar desde fuente

Requisitos: Rust estable (MSVC), Windows SDK con `rc.exe` y `git`. Detalles en [rust/README.md](rust/README.md).

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
cargo build --release --manifest-path rust\Cargo.toml
```

### Versión Python 1.3 y Linux

El código de la versión 1.3 basada en Python (con el soporte para Linux añadido por la comunidad en `run-linux.sh`) sigue en el repositorio y en el tag `1.3`. La versión 1.5 para Windows es el port nativo en Rust y no necesita esos archivos.

## Créditos

- Firma: [zsign](https://github.com/zhlynn/zsign) (licencia MIT).
- Wintun: [Wintun](https://www.wintun.net/) de WireGuard LLC (GPL-2.0).
- Protocolos y referencia: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL-3.0).
- Interfaz, icono y ajustes de este fork: **WaPeR**.
- Soporte Linux de la versión Python: **SoyKhaler**.
- Fork original: [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).

## Licencia

ATVLoader se distribuye bajo la **GNU General Public License v3.0** — ver [LICENSE](LICENSE). Las distribuciones derivadas deben mantener la misma licencia.
