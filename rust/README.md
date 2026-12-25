# ATVLoader — puerto nativo en Rust (v1.5)

Este directorio contiene el puerto nativo de ATVLoader (rama `rust-port`). Genera un único
`ATVLoader.exe` que no necesita Python, `pymobiledevice3`, `zsign.exe` externo ni `wintun.dll`
externo en tiempo de ejecución.

## Estado actual

- Interfaz escritas en egui/eframe, con textos en español e inglés (`ATVLOADER_LANG=es|en`).
- `zsign.exe` y `wintun.dll` incrustados en el ejecutable; se extraen a
  `%LOCALAPPDATA%\ATVLoader\bin\` cuando hace falta.
- Descubrimiento mDNS, emparejamiento RemotePairing (PIN, SRP-6a, Pair-Verify), túnel
  RemotePairing + TLS-PSK + Wintun y cliente RSD/RemoteXPC, todo en Rust.
- Instalación nativa de la IPA firmada mediante `StreamingZipConduit` sobre el mismo túnel.
- El túnel filtra el ruido multicast/IPv4 del host y envía un keepalive ICMPv6 cuando está
  inactivo, para que la conexión RSD siga respondiendo aunque se tarde en instalar.
- Si no se ejecuta como administrador, al arrancar pide elevación UAC y se relanza elevado
  (`ShellExecuteExW` con `runas`) para poder crear la interfaz Wintun.

## Compilar

Requisitos: Rust estable (toolchain MSVC), Windows SDK con `rc.exe` (para icono, versión y
manifiesto) y `git`. No hace falta Python. Al compilar hay que tener `zsign.exe` en la raíz del
repositorio (se incrusta en el `.exe`); `assets/wintun.dll` ya está en el repositorio.

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
.\rust\build-release.ps1
```

El ejecutable queda en `rust\target\release\ATVLoader.exe`. El script recompila con
`--remap-path-prefix` para que el binario no incruste rutas ni nombres de usuario locales.
También se puede compilar directamente con `cargo build --release --manifest-path rust\Cargo.toml`.

Para incrustar además un manifiesto `requireAdministrator` en el `.exe` (empaquetado final):

```powershell
$env:ATVLOADER_UAC_MANIFEST = "1"
cargo build --release --manifest-path rust\Cargo.toml
```

El manifiesto no se incrusta por defecto porque también se aplicaría al binario de pruebas de
`cargo test`, que así debe poder ejecutarse sin permisos de administrador. La auto-elevación en
tiempo de ejecución cubre el uso normal del ejecutable. Define `ATVLOADER_NO_ELEVATE=1` si
quieres abrirlo sin pedir UAC (por ejemplo, para probar la interfaz).

## Ejecutar las pruebas

```powershell
cargo test --release --manifest-path rust\Cargo.toml
```

Las pruebas de red reales están ignoradas por defecto. Las pruebas de extremo a extremo se
lanzan con variables de entorno (requieren administrador y un Apple TV emparejado):

```powershell
# Túnel + comprobación TCP contra el RSD
$env:ATVLOADER_SELFTEST_TUNNEL = "192.0.2.10"
$env:ATVLOADER_SELFTEST_ID = "<id-del-registro-de-emparejamiento>"

# Túnel + sondeo RSD + instalación de una IPA firmada
$env:ATVLOADER_SELFTEST_INSTALL = "C:\ruta\app-firmada.ipa"
$env:ATVLOADER_SELFTEST_LOG = "$env:TEMP\atvloader-selftest.log"

& .\rust\target\release\ATVLoader.exe
```

El registro de emparejamiento se guarda en `~/.pymobiledevice3/remote_<id>.plist`, igual que en
la aplicación Python.

## Licencia y créditos

- Licencia: GPL-3.0 (ver `LICENSE` en la raíz del repositorio).
- Firma: [zsign](https://github.com/zhlynn/zsign) (MIT).
- Wintun: [Wintun](https://www.wintun.net/) de WireGuard LLC (GPL-2.0).
- Protocolos y referencia: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL-3.0).
- Modificación y puerto nativo: WaPeR.
