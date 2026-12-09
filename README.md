# ATVLoader

**Español** · [English](README.en.md)

[![Release](https://img.shields.io/github/v/release/WaPeR/ATVLoader?color=7b5cff&label=release)](https://github.com/WaPeR/ATVLoader/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-2ee6a8)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078d4)](#requisitos-en-windows)
[![Python](https://img.shields.io/badge/python-3.10%2B-ffb020)](#requisitos-en-windows)

Instala apps de tvOS en tu Apple TV desde Windows o Linux. **Sin Mac, sin Xcode.**

<p align="center">
  <img src="docs/screenshot.png" width="72%" alt="ATVLoader: pasos 1-2 a la izquierda, 3-4 y el registro a la derecha">
</p>

## Características

- Interfaz de escritorio en dos columnas (pasos y registro siempre a la vista), con estado de dependencias (`zsign`, `pymobiledevice3`, admin) y progreso visible.
- **Interfaz en tu idioma**: se muestra en español si el sistema está en español y en inglés para el resto de idiomas. Puedes forzarlo con `ATVLOADER_LANG=es` o `ATVLOADER_LANG=en`.
- Firma de IPAs con [zsign](https://github.com/zhlynn/zsign).
- Descubre tu Apple TV por Bonjour y la empareja con el PIN que aparece en pantalla.
- Abre el túnel con `pymobiledevice3` e instala la app firmada.
- **Auto-reparación del registro de emparejamiento**: si el túnel falla porque el registro es anterior a `altIRK`, borra solo los registros obsoletos, te pide el PIN y reintenta automáticamente.
- Timeouts reales en túnel e instalación: la app no se queda colgada si un proceso hijo se queda en silencio.
- Log rotativo en `%USERPROFILE%\ATVLoader\logs\atvloader.log`.
- Todo se ejecuta en local: no se envía nada a servidores externos.

## Requisitos en Windows

- Windows 10/11
- Python 3.10+ (https://python.org — marca **"Add to PATH"** durante la instalación)
- **zsign.exe** — el binario de firma. Descarga `zsign-windows-x64.zip` desde
  [zhlynn/zsign releases](https://github.com/zhlynn/zsign/releases) y coloca
  `zsign.exe` junto a `ATVLoader.exe` (o en una carpeta `bin` al lado).
- **Microsoft C++ Build Tools** — necesario para compilar algunas dependencias de Python
  - Descarga: https://visualstudio.microsoft.com/es/visual-cpp-build-tools/
  - Durante la instalación, selecciona **"Desarrollo de escritorio con C++"**
- Apple TV en la misma red WiFi que tu PC
- **Tu propio certificado de firma (.p12) y perfil de aprovisionamiento (.mobileprovision)** — ver abajo

## ⚠️ Necesitas tu propio certificado

ATVLoader **no** incluye un certificado de firma. Debes aportar:

| Elemento | Qué es | Dónde conseguirlo |
|----------|--------|-------------------|
| IPA de tvOS | La app que quieres instalar | Compílala o consigue una IPA desencriptada |
| Certificado .p12 | Tu identidad de firma de Apple | [Apple Developer Portal](https://developer.apple.com) (99 $/año) o un servicio de firma |
| .mobileprovision | Perfil de aprovisionamiento vinculado a tu certificado + UDID del Apple TV | Apple Developer Portal — registra antes el UDID de tu Apple TV |

Sin una cuenta de Apple Developer de pago (o un servicio de firma equivalente) no puedes firmar apps.

## Configuración inicial

1. Instala Python 3.10+ y Microsoft C++ Build Tools (ver Requisitos)
2. Descarga el ZIP del release y extráelo en una carpeta
3. Ejecuta `SETUP_DEPS.bat` (instala pymobiledevice3 y el resto de dependencias)

## Uso en Windows

1. **Ejecuta ATVLoader.exe como Administrador** (clic derecho → Ejecutar como administrador)
   - ⚠️ El modo administrador es **obligatorio** para el paso del túnel — si no, fallará
2. **Selecciona la IPA** — elige el archivo de la app de tvOS
3. **Firma** — carga tu certificado .p12 y el perfil de aprovisionamiento, escribe la contraseña si tiene, y pulsa **Firmar IPA**
4. **Conecta el Apple TV:**
   - Pulsa **Escanear** para buscar tu Apple TV en la red
   - Selecciónala en el desplegable
   - Pulsa **Emparejar** — **hay que emparejar en cada sesión** (introduce el PIN de 6 dígitos que aparece en la TV). Reemparejar sobrescribe el anterior, no crea duplicados
   - Pulsa **Iniciar túnel** (requiere administrador) — reintenta automáticamente hasta 3 veces si falla
5. **Instala** — pulsa **Instalar app** para enviar la app firmada a tu Apple TV

## Linux

1. Instala Python 3.10+, Tkinter, soporte para entornos virtuales y `sudo`. En Debian/Ubuntu:

   ```sh
   sudo apt install python3 python3-venv python3-tk sudo
   ```

2. Instala una compilación nativa de [zsign](https://github.com/zhlynn/zsign) en tu `PATH` o copia el ejecutable a `bin/zsign` dentro del repositorio y dale permiso de ejecución (`chmod +x bin/zsign`).
3. Desde una terminal en tu sesión gráfica, ejecuta:

   ```sh
   ./run-linux.sh
   ```

El lanzador crea `.venv` e instala las dependencias de Python la primera vez y cuando cambia `requirements.txt`. Al pulsar **Iniciar túnel**, `sudo` puede pedirte la contraseña en esa terminal. El túnel necesita el dispositivo TUN del sistema (`/dev/net/tun`). La interfaz, el emparejamiento, la firma y la instalación se ejecutan con tu usuario. La IPA firmada y el log quedan en `~/ATVLoader/`.

## Solución de problemas

### Error de protocolo QUIC durante el túnel
El túnel reintenta automáticamente hasta 3 veces, pero si sigue fallando:
1. Asegúrate de ejecutar ATVLoader **como Administrador**
2. Vuelve a escanear tu Apple TV (cambia de puerto con frecuencia)
3. Reempareja el dispositivo (pulsa Pair otra vez — de todos modos deberías hacerlo cada sesión)
4. Prueba Start Tunnel de nuevo
5. Si persiste, reinicia el PC y el Apple TV, y comprueba que están en la misma red

### Registro de emparejamiento obsoleto / "Device is not connected"
Las versiones recientes de pymobiledevice3 guardan un `altIRK` en el registro de emparejamiento remoto.
Si el registro lo creó una versión anterior, el túnel falla con:

`RemotePairing record ... predates altIRK recording` seguido de `Device is not connected`.

ATVLoader lo detecta durante el paso del túnel y lo repara automáticamente: elimina **solo** los
registros obsoletos (los que no tienen `peer_alt_irk`; los emparejamientos válidos se conservan),
te pide que emparejes de nuevo (introduce el PIN que aparece en la TV) y reintenta el túnel.

Si aun así falla, límpialo manualmente y empareja otra vez:

```bat
python -m pymobiledevice3 remote pair
python -m pymobiledevice3 bonjour remotepairing-manual-pairing
```

### El túnel tarda demasiado o falla
- **Debes** ejecutar como Administrador
- Comprueba que el firewall no bloquea Python o pymobiledevice3
- Prueba a desactivar la VPN si tienes una activa

### El Apple TV no aparece al escanear
- Verifica que el Apple TV y el PC están en la misma WiFi/subred
- En el Apple TV: Ajustes → Mandos y dispositivos → App remota y dispositivos (debe estar activado)
- Prueba a aumentar el tiempo de escaneo o a escanear de nuevo

### Fallo al emparejar
- Introduce el PIN en cuanto aparezca en la TV
- Si el emparejamiento falla repetidamente, desempareja desde los ajustes del Apple TV y prueba otra vez

### Logs
Si algo falla, revisa el archivo de log para más detalles:
`%USERPROFILE%\ATVLoader\logs\atvloader.log`

## Notas

- **Empareja en cada sesión** — la conexión con el Apple TV no es persistente. Cada vez que abras ATVLoader: Escanear → Emparejar → Iniciar túnel → Instalar app. Reemparejar solo sobrescribe el anterior, no causa problemas
- El túnel tiene reintento automático (hasta 3 intentos) — si falla, mata los procesos obsoletos y lo vuelve a intentar
- Todo se ejecuta en local — no se envían datos a servidores externos
- Las IPAs firmadas se guardan en `~/ATVLoader/` por defecto

## Créditos

- Firma: [zsign](https://github.com/zhlynn/zsign) (licencia MIT)
- Comunicación con el dispositivo: [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) (GPL 3.0)
- Interfaz, icono y ajustes de este fork: **WaPeR** (`Mod. por WaPeR` en la cabecera)

## Licencia

ATVLoader se distribuye bajo la **GNU General Public License v3.0** — ver [LICENSE](LICENSE).
Este proyecto enlaza código GPL-3.0 (pymobiledevice3), por lo que las distribuciones derivadas deben mantener la misma licencia.

Este repositorio es un fork de [schultzyyy271/ATVLoader](https://github.com/schultzyyy271/ATVLoader).
