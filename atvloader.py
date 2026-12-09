#!/usr/bin/env python3
"""ATVLoader — sideload apps to Apple TV from Windows."""

import asyncio
import builtins
import importlib.util
import ipaddress
import logging
import os
import platform
import plistlib
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from dataclasses import dataclass, field
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

import customtkinter as ctk
from tkinter import filedialog, font as tkfont, messagebox

__version__ = "1.3"


# -- localization --
def _detect_language():
    """Spanish when the OS UI language is Spanish, English otherwise."""
    override = os.environ.get("ATVLOADER_LANG", "").strip().lower()
    if override:
        return "es" if override.startswith("es") else "en"
    if platform.system() == "Windows":
        try:
            import ctypes
            langid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            if (langid & 0x3FF) == 0x0A:  # LANG_SPANISH
                return "es"
            return "en"
        except Exception:
            pass
    try:
        import locale
        name = locale.getlocale()[0] or ""
    except Exception:
        name = ""
    if not name:
        name = os.environ.get("LANG") or os.environ.get("LC_ALL") or ""
    return "es" if str(name).lower().startswith("es") else "en"


LANG = _detect_language()

_ES = {
    # dependency labels / errors
    "Certificate": "Certificado",
    "Profile": "Perfil",
    "{label} not found: {path}": "{label} no encontrado: {path}",
    "Signing IPA with zsign...": "Firmando la IPA con zsign...",
    "Signed ({size:.1f} MB)": "Firmada ({size:.1f} MB)",
    "zsign failed: {detail}": "zsign falló: {detail}",
    "zsign error: {error}": "error de zsign: {error}",
    # discovery / pairing
    "Scanning network for Apple TVs...": "Buscando Apple TV en la red...",
    "Discovery error: {error}": "Error de búsqueda: {error}",
    "Found {count} device(s)": "{count} dispositivo(s) encontrado(s)",
    "Getting fresh connection...": "Obteniendo una conexión nueva...",
    "Fresh port: {address}:{port}": "Puerto nuevo: {address}:{port}",
    "Pairing cancelled": "Emparejamiento cancelado",
    "Connecting to {address}:{port}...": "Conectando a {address}:{port}...",
    "Apple TV will show a PIN — enter it when prompted": "El Apple TV mostrará un PIN: introdúcelo cuando se pida",
    "Paired successfully!": "¡Emparejado correctamente!",
    "Paired!": "¡Emparejado!",
    "Paired": "Emparejado",
    "Pairing...": "Emparejando...",
    "Already paired!": "¡Ya estaba emparejado!",
    "Pairing failed: {error}": "Error al emparejar: {error}",
    "Removed {count} outdated pairing record(s)": "Se eliminaron {count} registro(s) de emparejamiento obsoleto(s)",
    "Pairing error: {error}": "Error de emparejamiento: {error}",
    "✓ Paired": "✓ Emparejado",
    "○ Not Paired": "○ Sin emparejar",
    # tunnel
    "Starting tunnel...": "Iniciando el túnel...",
    "Outdated pairing record (no altIRK) detected": "Registro de emparejamiento obsoleto (sin altIRK) detectado",
    "QUIC protocol error — will retry...": "Error de protocolo QUIC: se reintentará...",
    "Tunnel ready: [{address}]:{port}": "Túnel listo: [{address}]:{port}",
    "Tunnel active": "Túnel activo",
    "Tunnel timed out (60s) — make sure you run as admin and the Apple TV is paired": "El túnel agotó el tiempo (60 s): ejecuta como administrador y comprueba que el Apple TV esté emparejado",
    "Tunnel exited (code {code}){detail}": "El túnel terminó (código {code}){detail}",
    "Tunnel closed unexpectedly": "El túnel se cerró inesperadamente",
    "Tunnel error: {error}": "Error del túnel: {error}",
    "Retry {attempt}/{total} — killing stale processes and waiting...": "Reintento {attempt}/{total}: cerrando procesos obsoletos y esperando...",
    "Attempt {attempt}/{total}...": "Intento {attempt}/{total}...",
    "Attempt {attempt} failed: {message}": "Intento {attempt} fallido: {message}",
    "Tunnel failed after {count} attempts. Re-pair your Apple TV and try again.": "El túnel falló tras {count} intentos. Vuelve a emparejar el Apple TV e inténtalo de nuevo.",
    # install
    "IPA not found: {path}": "IPA no encontrada: {path}",
    "Installing IPA to Apple TV...": "Instalando la IPA en el Apple TV...",
    "Installation complete!": "¡Instalación completada!",
    "App installed!": "¡App instalada!",
    "Error: {line}": "Error: {line}",
    "Install timed out (10 min) — check the Apple TV and try again": "La instalación agotó el tiempo (10 min): revisa el Apple TV e inténtalo de nuevo",
    "Install failed (exit {code}){detail}": "La instalación falló (código {code}){detail}",
    "Install failed: {error}": "Error de instalación: {error}",
    # pin dialog
    "Pair Apple TV": "Emparejar Apple TV",
    "Enter the PIN from your Apple TV": "Introduce el PIN de tu Apple TV",
    "A 6-digit code is shown on your TV screen": "En la pantalla del televisor aparecerá un código de 6 dígitos",
    "Cancel": "Cancelar",
    "Pair": "Emparejar",
    # generic widgets
    "ACTIVITY": "ACTIVIDAD",
    "Clear": "Limpiar",
    "No file selected": "Ningún archivo seleccionado",
    "Browse": "Examinar",
    "All files": "Todos los archivos",
    "GOOD TO KNOW": "CONSEJOS",
    "Signed apps go to ~/ATVLoader": "Las apps firmadas van a ~/ATVLoader",
    "Pair again every session": "Empareja de nuevo en cada sesión",
    "Run as administrator for the tunnel": "Ejecuta como administrador para el túnel",
    "Everything stays local": "Todo se queda en local",
    "WAITING": "EN ESPERA",
    # header / columns
    "Sideload tvOS apps from Windows — no Mac, no Xcode": "Instala apps de tvOS desde Windows: sin Mac, sin Xcode",
    "Mod. by WaPeR": "Mod. por WaPeR",
    "PREPARE THE APP": "PREPARA LA APP",
    "SEND IT TO YOUR APPLE TV": "ENVÍALA A TU APPLE TV",
    # step 1
    "Select IPA": "Selecciona la IPA",
    "Pick the tvOS app you want to install": "Elige la app de tvOS que quieres instalar",
    "IPA file": "Archivo IPA",
    # step 2
    "Sign the app": "Firma la app",
    "Use your Apple certificate and provisioning profile": "Usa tu certificado de Apple y tu perfil de aprovisionamiento",
    "Certificate (.p12)": "Certificado (.p12)",
    "Password": "Contraseña",
    "leave blank if none": "déjala vacía si no tiene",
    "Show": "Mostrar",
    "Hide": "Ocultar",
    "Provisioning profile": "Perfil de aprovisionamiento",
    "Bundle ID": "ID del bundle",
    "com.example.app (optional)": "com.example.app (opcional)",
    "Provisioning": "Aprovisionamiento",
    "Sign IPA": "Firmar IPA",
    # step 3
    "Connect Apple TV": "Conecta el Apple TV",
    "Scan, pair with the PIN and open the tunnel": "Busca, empareja con el PIN y abre el túnel",
    "Pair every session. On Apple TV: Settings → Remotes and Devices → Remote App and Devices.": "Empareja en cada sesión. En el Apple TV: Ajustes → Mandos y dispositivos → App y dispositivos remotos.",
    "Device": "Dispositivo",
    "No devices — click Scan": "Sin dispositivos: pulsa Escanear",
    "1. Scan": "1. Escanear",
    "2. Pair": "2. Emparejar",
    "3. Start Tunnel": "3. Iniciar túnel",
    # step 4
    "Install to Apple TV": "Instala en el Apple TV",
    "Send the signed app over the tunnel": "Envía la app firmada por el túnel",
    "Install App": "Instalar app",
    # environment check / activity log
    "zsign missing": "falta zsign",
    "zsign not found — place zsign.exe next to ATVLoader.exe": "No se encontró zsign: coloca zsign.exe junto a ATVLoader.exe",
    "pymobiledevice3 missing": "falta pymobiledevice3",
    "pymobiledevice3 missing — run SETUP_DEPS.bat": "Falta pymobiledevice3: ejecuta SETUP_DEPS.bat",
    "zeroconf missing": "falta zeroconf",
    "Platform: {platform}": "Plataforma: {platform}",
    "Running as Administrator ✓": "Ejecutando como administrador ✓",
    "not admin": "sin admin",
    "NOT running as admin — tunnel step will fail! Restart as admin.": "NO se está ejecutando como administrador: ¡el túnel fallará! Reinicia como administrador.",
    "Pair every session: Scan → Pair → Tunnel → Install.": "Empareja en cada sesión: Escanear → Emparejar → Túnel → Instalar.",
    "IPA: {name} ({size:.1f} MB)": "IPA: {name} ({size:.1f} MB)",
    "  Bundle: {bundle}": "  Bundle: {bundle}",
    "Selected: {name} at {address}:{port}": "Seleccionado: {name} en {address}:{port}",
    # action states
    "Signing...": "Firmando...",
    "Signed ✓": "Firmada ✓",
    "Failed": "Falló",
    "Scanning...": "Buscando...",
    "{count} found": "{count} encontrado(s)",
    "No devices": "Sin dispositivos",
    "No devices found": "No se encontraron dispositivos",
    "Paired ✓": "Emparejado ✓",
    "Pairing failed": "Error al emparejar",
    "Connecting...": "Conectando...",
    "Connected": "Conectado",
    "Tunnel failed": "Error del túnel",
    "Tunnel Active ✓": "Túnel activo ✓",
    "Starting...": "Iniciando...",
    "Installing...": "Instalando...",
    "Installed ✓": "Instalada ✓",
    "Signed: {path}": "Firmada: {path}",
    "Failed: {message}": "Falló: {message}",
    "Pairing with {name}...": "Emparejando con {name}...",
    "Outdated pairing record found — repairing automatically...": "Registro de emparejamiento obsoleto: reparando automáticamente...",
    "Your Apple TV will show a PIN. Enter it to re-pair.": "El Apple TV mostrará un PIN. Introdúcelo para volver a emparejar.",
    "{message} Retrying tunnel...": "{message} Reintentando el túnel...",
    "Removed {count} outdated pairing record(s). Scan and Pair again, then Start Tunnel.": "Se eliminaron {count} registro(s) obsoleto(s). Vuelve a Escanear y Emparejar, luego inicia el túnel.",
    "No device selected for automatic re-pairing": "No hay dispositivo seleccionado para reemparejar automáticamente",
    "Installing to Apple TV...": "Instalando en el Apple TV...",
    "Check your Apple TV!": "¡Mira tu Apple TV!",
    # dialogs
    "Missing": "Falta",
    "Select an IPA first": "Selecciona primero una IPA",
    "Select a .p12 certificate": "Selecciona un certificado .p12",
    "Select a provisioning profile": "Selecciona un perfil de aprovisionamiento",
    "zsign not found — install it on PATH or place it in bin/": "No se encontró zsign: instálalo en PATH o ponlo en bin/",
    "zsign executable not found": "No se encontró el ejecutable zsign",
    "pymobiledevice3 missing — run ./run-linux.sh": "Falta pymobiledevice3: ejecuta ./run-linux.sh",
    "Start the tunnel with sudo": "Inicia el túnel con sudo",
    "sudo missing": "falta sudo",
    "sudo is required to start the tunnel on Linux.": "Se necesita sudo para iniciar el túnel en Linux.",
    "If sudo asks for a password, enter it in the terminal running ATVLoader.": "Si sudo pide una contraseña, escríbela en la terminal donde abriste ATVLoader.",
    "Tunnel timed out (60s) — check the terminal and make sure the Apple TV is paired": "El túnel agotó el tiempo (60 s): revisa la terminal y comprueba el emparejamiento",
    "zsign.exe not found": "No se encontró zsign.exe",
    "No device": "Sin dispositivo",
    "Scan for devices first": "Busca dispositivos primero",
    "Admin Required": "Se requieren permisos de administrador",
    "Tunnel requires Administrator privileges.\n\nClose ATVLoader, right-click the .exe, and select 'Run as administrator'.": "El túnel requiere permisos de administrador.\n\nCierra ATVLoader, haz clic derecho en el .exe y elige «Ejecutar como administrador».",
    "No tunnel": "Sin túnel",
    "Sign an IPA first (Step 2)": "Firma primero una IPA (paso 2)",
    "Start a tunnel first (Step 3)": "Inicia primero un túnel (paso 3)",
}


def tr(text, **values):
    """Return a UI string in the active language (Spanish only when needed)."""
    out = _ES.get(text, text) if LANG == "es" else text
    if values:
        try:
            return out.format(**values)
        except (KeyError, IndexError):
            return out
    return out


def _setup_logging():
    """Log to the console and to a rotating file for post-mortem debugging."""
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.INFO)

    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root.addHandler(console)

    try:
        log_dir = Path.home() / "ATVLoader" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_dir / "atvloader.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
    except Exception:
        pass


_setup_logging()
log = logging.getLogger("ATVLoader")

# -- admin check --
def is_admin():
    """Check if running with admin privileges (Windows)."""
    if platform.system() != "Windows":
        return os.geteuid() == 0 if hasattr(os, 'geteuid') else True
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

# -- async helpers --
_bg_loop = None
_bg_thread = None

def _ensure_bg_loop():
    global _bg_loop, _bg_thread
    if _bg_loop is not None and _bg_loop.is_running():
        return
    _bg_loop = asyncio.new_event_loop()
    _bg_thread = threading.Thread(target=_bg_loop.run_forever, daemon=True)
    _bg_thread.start()

def run_async(coro, timeout=300):
    _ensure_bg_loop()
    return asyncio.run_coroutine_threadsafe(coro, _bg_loop).result(timeout=timeout)


def _terminate_process(proc, timeout=5):
    """Terminate a subprocess and make sure it is really gone."""
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        proc.wait(timeout=timeout)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _iter_process_output(proc, timeout):
    """Yield stdout lines from `proc` with a hard timeout.

    Plain ``readline()`` blocks forever if the child goes silent, so a
    background thread drains the pipe into a queue and the caller waits with
    deadlines. Raises TimeoutError after `timeout` seconds without EOF and
    terminates the process.
    """
    lines = queue.Queue(maxsize=2000)

    def reader():
        try:
            for line in proc.stdout:
                try:
                    lines.put(line, timeout=1.0)
                except queue.Full:
                    pass
        finally:
            try:
                lines.put(None, timeout=1.0)
            except queue.Full:
                pass

    threading.Thread(target=reader, daemon=True).start()

    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _terminate_process(proc)
            raise TimeoutError(f"no output for {timeout:.0f}s")
        try:
            line = lines.get(timeout=min(remaining, 1.0))
        except queue.Empty:
            if proc.poll() is not None:
                try:
                    line = lines.get_nowait()
                except queue.Empty:
                    return
            else:
                continue
        if line is None:
            return
        yield line


def _is_host_address(token):
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def _is_port(token):
    try:
        port = int(token)
    except (TypeError, ValueError):
        return False
    return 0 < port < 65536


# Returned by start_tunnel when the stored pairing record is too old to work
# over Bonjour (created before pymobiledevice3 started recording altIRK).
STALE_PAIRING = "stale-pairing-record"


def _is_fatal_tunnel_error(message):
    """True for tunnel errors that a retry cannot fix (missing/not installed)."""
    low = str(message).lower()
    return any(marker in low for marker in (
        "not found", "not installed", "no encontrad", "no instalad"))


def _pairing_records_dir():
    """Folder where pymobiledevice3 keeps its remote pairing records."""
    if platform.system() == "Linux":
        from pymobiledevice3.common import get_home_folder

        return get_home_folder()
    return Path.home() / ".pymobiledevice3"


def clear_stale_pair_records(identifier=None):
    """Delete remote pairing records that predate altIRK support.

    Those records cannot be matched over Bonjour, so `start-tunnel` fails with
    "Device is not connected". Only records missing the ``peer_alt_irk`` key are
    removed, so valid pairings (ours or other devices') are preserved.
    """
    base = _pairing_records_dir()
    if not base.is_dir():
        return 0
    pattern = f"remote_{identifier}.plist" if identifier else "remote_*.plist"
    removed = 0
    for record in base.glob(pattern):
        try:
            data = plistlib.loads(record.read_bytes())
        except Exception as e:
            log.warning(f"Could not read pairing record {record.name}: {e}")
            continue
        if data.get("peer_alt_irk"):
            continue
        try:
            record.unlink()
            removed += 1
            log.info(f"Removed outdated pairing record: {record.name}")
        except Exception as e:
            log.warning(f"Could not remove pairing record {record.name}: {e}")
    return removed


# -- data models --
@dataclass
class AppleTVDevice:
    name: str
    address: str
    port: int
    identifier: str = ""
    paired: bool = False

    def display(self):
        s = tr("✓ Paired") if self.paired else tr("○ Not Paired")
        return f"{self.name}  ({self.address})  [{s}]"

@dataclass
class AppState:
    ipa_path: Optional[str] = None
    signed_ipa_path: Optional[str] = None
    zsign_path: Optional[str] = None
    output_dir: str = ""
    selected_device: Optional[AppleTVDevice] = None
    discovered_devices: list = field(default_factory=list)
    service_provider: Optional[object] = None
    tunnel_proc: Optional[subprocess.Popen] = None
    rsd_address: Optional[str] = None
    rsd_port: Optional[int] = None

    def __post_init__(self):
        self.output_dir = str(Path.home() / "ATVLoader")
        os.makedirs(self.output_dir, exist_ok=True)

# -- paths --
def get_app_dir():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))

def find_zsign():
    app_dir = get_app_dir()
    if platform.system() == "Linux":
        for candidate in (Path(app_dir) / "zsign", Path(app_dir) / "bin" / "zsign", shutil.which("zsign")):
            if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return os.path.abspath(candidate)
        return None

    for c in [os.path.join(app_dir, "zsign.exe"), os.path.join(app_dir, "zsign"),
              os.path.join(app_dir, "bin", "zsign.exe"), os.path.join(os.getcwd(), "zsign.exe"),
              shutil.which("zsign")]:
        if c and os.path.isfile(c):
            return os.path.abspath(c)
    return None

def get_python():
    """Find python. When running as .exe, use system python."""
    if not getattr(sys, 'frozen', False):
        return sys.executable
    for c in [shutil.which("python"), shutil.which("python3")]:
        if c and os.path.isfile(c):
            return c
    return "python"

# -- signing (zsign) --
def sign_ipa(ipa_path, p12_path, p12_password, provision_path, output_path, zsign_path,
             bundle_id=None, progress_callback=None):
    for label, path in [("zsign", zsign_path), ("IPA", ipa_path),
                        (tr("Certificate"), p12_path), (tr("Profile"), provision_path)]:
        if not os.path.isfile(path):
            return False, tr("{label} not found: {path}", label=label, path=path)
    cmd = [zsign_path, "-k", p12_path, "-p", p12_password, "-m", provision_path, "-z", "9", "-o", output_path]
    if bundle_id: cmd.extend(["-b", bundle_id])
    cmd.append(ipa_path)
    if progress_callback: progress_callback(tr("Signing IPA with zsign..."))
    try:
        kwargs = {"capture_output": True, "text": True, "timeout": 300}
        if platform.system() == "Windows": kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        result = subprocess.run(cmd, **kwargs)
        if result.returncode == 0 and os.path.isfile(output_path):
            return True, tr("Signed ({size:.1f} MB)", size=os.path.getsize(output_path)/1048576)
        return False, tr("zsign failed: {detail}", detail=result.stderr.strip() or result.stdout.strip())
    except Exception as e:
        return False, tr("zsign error: {error}", error=e)

# -- discovery (bonjour/zeroconf) --
def discover_apple_tvs(timeout=8.0, progress_callback=None):
    devices = []
    if progress_callback: progress_callback(tr("Scanning network for Apple TVs..."))
    try:
        from zeroconf import Zeroconf, ServiceBrowser
        found = []
        class L:
            def add_service(self, zc, stype, name):
                try:
                    info = zc.get_service_info(stype, name)
                    if info: found.append(info)
                except Exception: pass
            def remove_service(self, *a): pass
            def update_service(self, *a): pass

        for stype in ["_remotepairing-manual-pairing._tcp.local.", "_remotepairing._tcp.local."]:
            zc = Zeroconf()
            ServiceBrowser(zc, stype, L())
            time.sleep(timeout)
            zc.close()
            if found: break

        seen = set()
        for info in found:
            addr = info.parsed_addresses()[0] if info.parsed_addresses() else "unknown"
            name = info.name.split("._")[0]
            ident = info.properties.get(b'identifier', b'').decode() if info.properties else ""
            key = f"{addr}:{info.port}"
            if key in seen: continue
            seen.add(key)
            devices.append(AppleTVDevice(name=name, address=addr, port=info.port, identifier=ident))
            log.info(f"Found: {name} at {addr}:{info.port}")
    except Exception as e:
        log.error(f"Discovery failed: {e}")
        if progress_callback: progress_callback(tr("Discovery error: {error}", error=e))
    if progress_callback: progress_callback(tr("Found {count} device(s)", count=len(devices)))
    return devices

# -- pairing --
async def _pair_device(ip, port, identifier, pin_callback=None, progress_callback=None):
    from pymobiledevice3.remote.tunnel_service import create_core_device_service_using_remotepairing_manual_pairing
    from pymobiledevice3.exceptions import RemotePairingCompletedError

    # rescan to get current port (apple tv changes it)
    if progress_callback: progress_callback(tr("Getting fresh connection..."))
    try:
        fresh = discover_apple_tvs(timeout=5.0)
        for d in fresh:
            if d.address == ip:
                port = d.port
                identifier = d.identifier or identifier
                if progress_callback: progress_callback(tr("Fresh port: {address}:{port}", address=ip, port=port))
                break
    except Exception as e:
        log.debug(f"Fresh port lookup failed: {e}")

    # intercept pymobiledevice3's input() call so we can show a GUI dialog
    original_input = builtins.input
    def gui_input(prompt=""):
        log.info(f"pymobiledevice3 asks: {prompt}")
        if pin_callback:
            pin = pin_callback()
            if pin: return pin
            raise Exception(tr("Pairing cancelled"))
        return original_input(prompt)
    builtins.input = gui_input

    try:
        if progress_callback:
            progress_callback(tr("Connecting to {address}:{port}...", address=ip, port=port))
            progress_callback(tr("Apple TV will show a PIN — enter it when prompted"))

        try:
            await create_core_device_service_using_remotepairing_manual_pairing(
                identifier, ip, port, autopair=True
            )
            if progress_callback: progress_callback(tr("Paired successfully!"))
            return True, tr("Paired!")
        except RemotePairingCompletedError:
            if progress_callback: progress_callback(tr("Already paired!"))
            return True, tr("Already paired!")
    except Exception as e:
        log.error(f"Pairing failed: {e}", exc_info=True)
        return False, tr("Pairing failed: {error}", error=e)
    finally:
        builtins.input = original_input

def pair_device(device, pin_callback=None, progress_callback=None):
    try:
        removed = clear_stale_pair_records()
        if removed and progress_callback:
            progress_callback(tr("Removed {count} outdated pairing record(s)", count=removed))
        return run_async(_pair_device(device.address, device.port, device.identifier,
                                      pin_callback=pin_callback, progress_callback=progress_callback), timeout=120)
    except Exception as e:
        return False, tr("Pairing error: {error}", error=e)

# -- tunnel (pymobiledevice3 cli) --
def _kill_stale_tunnels():
    """Kill leftover pymobiledevice3 tunnel processes from earlier runs."""
    try:
        if platform.system() == "Windows":
            ps = (
                "Get-CimInstance Win32_Process "
                "-Filter \"Name='python.exe' or Name='pythonw.exe' or Name='pymobiledevice3.exe'\" | "
                "Where-Object { $_.CommandLine -match 'pymobiledevice3' -and "
                "$_.CommandLine -match 'start-tunnel' } | "
                "Select-Object -ExpandProperty ProcessId"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True, text=True, timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            pids = [p.strip() for p in result.stdout.splitlines() if p.strip().isdigit()]
            for pid in pids:
                subprocess.run(
                    ["taskkill", "/F", "/PID", pid],
                    capture_output=True, text=True, timeout=10,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            if pids:
                log.info(f"Killed {len(pids)} stale tunnel process(es)")
        elif platform.system() != "Linux":
            subprocess.run(["pkill", "-f", "pymobiledevice3.*start-tunnel"],
                           capture_output=True, timeout=10)
    except Exception as e:
        log.warning(f"Could not clean up stale tunnels: {e}")

def _start_tunnel_once(udid=None, progress_callback=None):
    """Single tunnel attempt. Returns (ok, msg, process, address, port)."""
    python = get_python()
    cmd = [python, "-m", "pymobiledevice3", "remote", "start-tunnel", "-t", "wifi", "--script-mode"]

    if platform.system() == "Linux" and not is_admin():
        sudo = shutil.which("sudo")
        if not sudo:
            return False, tr("sudo is required to start the tunnel on Linux."), None, None, None
        cmd.insert(0, sudo)
        if os.environ.get("XDG_DATA_HOME"):
            cmd.insert(1, "--preserve-env=XDG_DATA_HOME")

    # skip device prompt if we know the udid
    if udid:
        cmd.extend(["--udid", udid])

    if progress_callback:
        progress_callback(tr("Starting tunnel..."))

    proc = None
    try:
        # force utf-8 to avoid encoding crashes on windows
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"

        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
        }
        if platform.system() == "Windows":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        proc = subprocess.Popen(cmd, **kwargs)

        rsd_address = None
        rsd_port = None
        tail = []

        try:
            for line in _iter_process_output(proc, timeout=60):
                # strip ansi color codes
                clean = re.sub(r'\x1b\[[0-9;]*m', '', line).strip()
                if not clean:
                    continue

                tail.append(clean)
                del tail[:-8]
                log.info(f"[tunnel] {clean}")
                if progress_callback:
                    progress_callback(f"[tunnel] {clean}")

                # parse address/port from output
                if "RSD Address:" in clean:
                    rsd_address = clean.split("RSD Address:")[1].strip()
                elif "RSD Port:" in clean:
                    try:
                        rsd_port = int(clean.split("RSD Port:")[1].strip())
                    except ValueError:
                        pass
                elif "predates altirk" in clean.lower():
                    if progress_callback:
                        progress_callback(tr("Outdated pairing record (no altIRK) detected"))
                    _terminate_process(proc)
                    return False, STALE_PAIRING, None, None, None
                elif "quic" in clean.lower() and "error" in clean.lower():
                    if progress_callback:
                        progress_callback(tr("QUIC protocol error — will retry..."))
                    _terminate_process(proc)
                    return False, "QUIC protocol error", None, None, None
                elif "tunnel created" in clean.lower():
                    # script-mode address comes on the next line
                    continue
                else:
                    # script mode: "ADDRESS PORT"
                    parts = clean.split()
                    if len(parts) == 2 and _is_host_address(parts[0]) and _is_port(parts[1]):
                        rsd_address, rsd_port = parts[0], int(parts[1])

                if rsd_address and rsd_port:
                    if progress_callback:
                        progress_callback(tr("Tunnel ready: [{address}]:{port}",
                                             address=rsd_address, port=rsd_port))
                    return True, tr("Tunnel active"), proc, rsd_address, rsd_port
        except TimeoutError:
            if platform.system() == "Linux":
                return False, tr("Tunnel timed out (60s) — check the terminal and make sure the Apple TV is paired"), None, None, None
            return False, tr("Tunnel timed out (60s) — make sure you run as admin "
                             "and the Apple TV is paired"), None, None, None

        code = proc.poll()
        detail = f": {' | '.join(tail[-3:])}" if tail else ""
        if code is not None:
            return False, tr("Tunnel exited (code {code}){detail}", code=code, detail=detail), None, None, None
        _terminate_process(proc)
        return False, tr("Tunnel closed unexpectedly"), None, None, None

    except Exception as e:
        _terminate_process(proc)
        log.error(f"Tunnel error: {e}", exc_info=True)
        return False, tr("Tunnel error: {error}", error=e), None, None, None

def start_tunnel(udid=None, max_retries=3, progress_callback=None):
    """Start tunnel with auto-retry. Kills stale processes and retries on failure."""
    linux = platform.system() == "Linux"
    for attempt in range(1, max_retries + 1):
        if attempt > 1:
            if progress_callback:
                message = ("Attempt {attempt}/{total}..." if linux else
                           "Retry {attempt}/{total} — killing stale processes and waiting...")
                progress_callback(tr(message, attempt=attempt, total=max_retries))
            if not linux:
                _kill_stale_tunnels()
            time.sleep(3)

        if progress_callback:
            if attempt == 1:
                progress_callback(tr("Starting tunnel..."))
            elif not linux:
                progress_callback(tr("Attempt {attempt}/{total}...", attempt=attempt, total=max_retries))

        ok, msg, proc, addr, port = _start_tunnel_once(udid=udid, progress_callback=progress_callback)
        if ok:
            return ok, msg, proc, addr, port

        if progress_callback:
            progress_callback(tr("Attempt {attempt} failed: {message}", attempt=attempt, message=msg))

        # don't retry on errors that a retry cannot fix
        if msg == STALE_PAIRING or _is_fatal_tunnel_error(msg):
            return ok, msg, proc, addr, port

    return False, tr("Tunnel failed after {count} attempts. Re-pair your Apple TV and try again.",
                     count=max_retries), None, None, None

# -- install --
def install_ipa(ipa_path, rsd_address, rsd_port, progress_callback=None):
    if not os.path.isfile(ipa_path):
        return False, tr("IPA not found: {path}", path=ipa_path)

    python = get_python()
    cmd = [python, "-m", "pymobiledevice3", "apps", "install", ipa_path, "--rsd", rsd_address, str(rsd_port)]

    if progress_callback:
        progress_callback(tr("Installing IPA to Apple TV..."))

    proc = None
    last_error = ""
    try:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
        }
        if platform.system() == "Windows":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        proc = subprocess.Popen(cmd, **kwargs)

        try:
            for line in _iter_process_output(proc, timeout=600):
                line = line.strip()
                if not line:
                    continue

                log.info(f"[install] {line}")
                low = line.lower()

                if ("installation succeed" in low or "installation completed" in low
                        or "install complete" in low):
                    if progress_callback:
                        progress_callback(tr("Installation complete!"))
                    return True, tr("App installed!")
                if "error" in low or "failed" in low:
                    last_error = line
                    if progress_callback:
                        progress_callback(tr("Error: {line}", line=line))
        except TimeoutError:
            return False, tr("Install timed out (10 min) — check the Apple TV and try again")

        code = proc.wait(timeout=10)
        if code == 0:
            return True, tr("App installed!")
        detail = f": {last_error}" if last_error else ""
        return False, tr("Install failed (exit {code}){detail}", code=code, detail=detail)

    except Exception as e:
        _terminate_process(proc)
        log.error(f"Install failed: {e}", exc_info=True)
        return False, tr("Install failed: {error}", error=e)

# -- gui --
C = {
    "bg": "#0a0c11",
    "surface": "#11141d",
    "surface_alt": "#171c28",
    "input": "#1b2130",
    "border": "#252c3c",
    "border_h": "#39425a",
    "text": "#e9ecf5",
    "dim": "#8b93a8",
    "muted": "#5b6378",
    "accent": "#7b5cff",
    "accent_h": "#947dff",
    "accent_soft": "#241f45",
    "ok": "#2ee6a8",
    "ok_soft": "#0e2f27",
    "warn": "#ffb020",
    "warn_soft": "#32260b",
    "err": "#ff5c6c",
    "err_soft": "#331319",
}

F_UI = "Segoe UI"
F_MONO = "Consolas"


def _short_path(path, limit=64):
    """Middle-ellipsis a long path so it fits on one line."""
    if len(path) <= limit:
        return path
    keep = limit - 3
    left = keep // 2
    right = keep - left
    return f"{path[:left]}...{path[-right:]}"


def _clip(text, limit=24):
    """Ellipsis a short label at the end."""
    return text if len(text) <= limit else f"{text[:limit - 1]}…"


def _primary_button(parent, text, command=None, **kw):
    return ctk.CTkButton(
        parent, text=text, command=command,
        height=kw.pop("height", 40), corner_radius=10,
        font=(F_UI, kw.pop("font_size", 13), "bold"),
        fg_color=C["accent"], hover_color=C["accent_h"],
        text_color="#ffffff", text_color_disabled="#cfc9ff", **kw,
    )


def _ghost_button(parent, text, command=None, **kw):
    return ctk.CTkButton(
        parent, text=text, command=command,
        height=kw.pop("height", 34), corner_radius=9,
        font=(F_UI, kw.pop("font_size", 12), "bold"),
        fg_color=C["surface_alt"], hover_color=C["input"],
        border_width=1, border_color=C["border"],
        text_color=C["text"], text_color_disabled=C["muted"], **kw,
    )


def _icon_image(size=512):
    """Draw the ATVLoader icon: rounded purple tile with a white share arrow.

    Returns None if Pillow is unavailable.
    """
    try:
        from PIL import Image, ImageDraw
    except Exception:
        return None
    size = max(int(size), 16)
    k = size / 512

    grad = Image.new("RGB", (1, size))
    top, bottom = (138, 109, 255), (97, 66, 235)
    for y in range(size):
        t = y / (size - 1)
        grad.putpixel((0, y), tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)))
    grad = grad.resize((size, size))

    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=max(1, int(size * 0.219)), fill=255,
    )
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)

    draw = ImageDraw.Draw(img)
    stroke = max(1, round(34 * k))
    white = "#ffffff"

    def dot(x, y, r):
        draw.ellipse((x - r, y - r, x + r, y + r), fill=white)

    # open tray
    draw.line(
        ((116 * k, 286 * k), (116 * k, 384 * k), (396 * k, 384 * k), (396 * k, 286 * k)),
        fill=white, width=stroke, joint="curve",
    )
    dot(116 * k, 286 * k, stroke / 2)
    dot(396 * k, 286 * k, stroke / 2)

    # short rounded arrow coming out of the tray
    cx = 256 * k
    tip_y, head_y, shaft_bottom = 122 * k, 198 * k, 330 * k
    half = 60 * k
    draw.line((cx, tip_y, cx, shaft_bottom), fill=white, width=stroke)
    draw.line((cx, tip_y, cx - half, head_y), fill=white, width=stroke)
    draw.line((cx, tip_y, cx + half, head_y), fill=white, width=stroke)
    dot(cx, tip_y, stroke / 2)
    dot(cx - half, head_y, stroke / 2)
    dot(cx + half, head_y, stroke / 2)
    dot(cx, shaft_bottom, stroke / 2)
    return img


def _asset_path(name):
    """Path to a bundled asset, both from source and from the PyInstaller build."""
    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "assets", name)


class StatusChip(ctk.CTkFrame):
    """Small pill that shows whether an optional dependency is available."""

    def __init__(self, parent, label, **kw):
        super().__init__(parent, fg_color=C["surface"], corner_radius=9,
                         border_width=1, border_color=C["border"], **kw)
        self.dot = ctk.CTkLabel(self, text="●", width=12, font=(F_UI, 9), text_color=C["muted"])
        self.dot.pack(side="left", padx=(10, 5))
        self.txt = ctk.CTkLabel(self, text=label, font=(F_UI, 11), text_color=C["dim"])
        self.txt.pack(side="left", padx=(0, 10))

    def set(self, state, label=None):
        self.dot.configure(text_color={
            "ok": C["ok"], "warn": C["warn"], "err": C["err"],
        }.get(state, C["muted"]))
        self.txt.configure(text_color=C["text"] if state == "ok" else C["dim"])
        if label is not None:
            self.txt.configure(text=label)


class PinDialog(ctk.CTkToplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title(tr("Pair Apple TV"))
        self.configure(fg_color=C["bg"])
        self.resizable(False, False)
        self.transient(parent)
        self.pin_value = None

        card = ctk.CTkFrame(self, fg_color=C["surface"], corner_radius=16,
                            border_width=1, border_color=C["border"])
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ctk.CTkLabel(card, text=tr("Enter the PIN from your Apple TV"),
                     font=(F_UI, 15, "bold"), text_color=C["text"]).pack(pady=(22, 2))
        ctk.CTkLabel(card, text=tr("A 6-digit code is shown on your TV screen"),
                     font=(F_UI, 11), text_color=C["dim"]).pack(pady=(0, 14))

        self.entry = ctk.CTkEntry(
            card, font=(F_MONO, 30, "bold"), fg_color=C["bg"],
            border_color=C["accent"], border_width=2, text_color=C["text"],
            height=56, width=220, justify="center", placeholder_text="••••••",
            corner_radius=12,
        )
        self.entry.pack()

        row = ctk.CTkFrame(card, fg_color="transparent")
        row.pack(fill="x", padx=24, pady=(16, 20))
        _ghost_button(row, tr("Cancel"), self._cancel, height=38).pack(
            side="left", fill="x", expand=True, padx=(0, 6))
        _primary_button(row, tr("Pair"), self._ok, height=38).pack(
            side="left", fill="x", expand=True, padx=(6, 0))

        self.entry.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self._cancel())
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        self.update_idletasks()
        w, h = 430, 275
        x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        self.geometry(f"{w}x{h}+{max(x, 0)}+{max(y, 0)}")
        self.after(120, lambda: self.entry.focus_force() if self.winfo_exists() else None)
        self.grab_set()

    def _ok(self):
        self.pin_value = self.entry.get().strip() or None
        self.destroy()

    def _cancel(self):
        self.pin_value = None
        self.destroy()

    def get_pin(self):
        self.wait_window()
        return self.pin_value


class LogPanel(ctk.CTkFrame):
    def __init__(self, parent, **kw):
        super().__init__(parent, fg_color=C["surface"], corner_radius=14,
                         border_width=1, border_color=C["border"], **kw)
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.pack(fill="x", padx=14, pady=(10, 2))
        ctk.CTkLabel(head, text=tr("ACTIVITY"), font=(F_UI, 10, "bold"),
                     text_color=C["muted"]).pack(side="left")
        ctk.CTkButton(head, text=tr("Clear"), width=54, height=22, font=(F_UI, 10),
                      fg_color="transparent", hover_color=C["surface_alt"],
                      text_color=C["dim"], corner_radius=6,
                      command=self.clear).pack(side="right")

        self.tb = ctk.CTkTextbox(self, font=(F_MONO, 11), fg_color=C["bg"],
                                 text_color=C["dim"], corner_radius=10, height=110,
                                 wrap="word", state="disabled")
        self.tb.pack(padx=10, pady=(0, 10), fill="both", expand=True)
        for level, color in (("info", C["dim"]), ("success", C["ok"]),
                             ("warning", C["warn"]), ("error", C["err"]),
                             ("time", C["muted"])):
            self.tb.tag_config(level, foreground=color)

    def append(self, text, level="info"):
        self.tb.configure(state="normal")
        prefix = {"info": "›", "success": "✓", "warning": "⚠", "error": "✗"}.get(level, "›")
        self.tb.insert("end", f"  {time.strftime('%H:%M:%S')}  ", "time")
        self.tb.insert("end", f"{prefix}  {text}\n", level)
        self.tb.see("end")
        self.tb.configure(state="disabled")

    def clear(self):
        self.tb.configure(state="normal")
        self.tb.delete("1.0", "end")
        self.tb.configure(state="disabled")


class FilePicker(ctk.CTkFrame):
    def __init__(self, parent, label, ftypes, on_select=None, **kw):
        super().__init__(parent, fg_color="transparent", **kw)
        self.ftypes, self.on_select, self.filepath = ftypes, on_select, None
        self._budget = 0

        self.box = ctk.CTkFrame(self, fg_color=C["input"], corner_radius=10,
                                border_width=1, border_color=C["border"])
        self.box.pack(fill="x")
        self.box.bind("<Configure>", self._fit)

        left = ctk.CTkFrame(self.box, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True, padx=(12, 8), pady=8)
        self.lbl = ctk.CTkLabel(left, text=label, font=(F_UI, 11, "bold"), height=16,
                                text_color=C["dim"], anchor="w")
        self.lbl.pack(fill="x")
        self.pv = ctk.StringVar(value=tr("No file selected"))
        self.pl = ctk.CTkLabel(left, textvariable=self.pv, font=(F_MONO, 11), height=18,
                               text_color=C["muted"], anchor="w")
        self.pl.pack(fill="x")

        _ghost_button(self.box, tr("Browse"), self._browse, height=32,
                      font_size=11, width=84).pack(side="right", padx=8)

    def _fit_chars(self, width_px):
        """Characters of the mono path label that fit before the Browse button."""
        scale = self._get_widget_scaling()
        char_px = None
        for attr in ("_label", "_text_label"):
            try:
                spec = getattr(self.pl, attr).cget("font")
                char_px = tkfont.Font(root=self, font=spec).measure("0")
                break
            except Exception:
                continue
        if not char_px:
            char_px = tkfont.Font(root=self, family=F_MONO,
                                  size=-max(9, int(11 * scale))).measure("0")
        reserved = int(128 * scale)
        return max(14, (width_px - reserved) // max(1, char_px))

    def _fit(self, event=None):
        if not self.filepath:
            return
        width = event.width if event is not None else self.box.winfo_width()
        budget = self._fit_chars(width)
        if budget != self._budget:
            self._budget = budget
            self.pv.set(_short_path(self.filepath, budget))

    def _browse(self):
        p = filedialog.askopenfilename(filetypes=self.ftypes)
        if p:
            self.filepath = p
            self.pv.set(_short_path(p))
            self.pl.configure(text_color=C["text"])
            self.lbl.configure(text_color=C["ok"])
            self.box.configure(border_color=C["ok"])
            self._budget = 0
            self._fit()
            if self.on_select:
                self.on_select(p)

    def get_path(self):
        return self.filepath


class TipsCard(ctk.CTkFrame):
    """Small static panel with usage reminders, fills the left column."""

    def __init__(self, parent, **kw):
        super().__init__(parent, fg_color=C["surface"], corner_radius=14,
                         border_width=1, border_color=C["border"], **kw)
        ctk.CTkLabel(self, text=tr("GOOD TO KNOW"), font=(F_UI, 9, "bold"), height=14,
                     text_color=C["muted"], anchor="w").pack(
            fill="x", padx=16, pady=(10, 6))
        for text in (
            tr("Signed apps go to ~/ATVLoader"),
            tr("Pair again every session"),
            tr("Start the tunnel with sudo" if platform.system() == "Linux"
               else "Run as administrator for the tunnel"),
            tr("Everything stays local"),
        ):
            ctk.CTkLabel(self, text=f"·  {text}", font=(F_UI, 10), height=18,
                         text_color=C["dim"], anchor="w").pack(
                fill="x", padx=16, pady=(0, 2))


class StepCard(ctk.CTkFrame):
    def __init__(self, parent, num, title, subtitle="", **kw):
        super().__init__(parent, fg_color=C["surface"], corner_radius=14, height=1,
                         border_width=1, border_color=C["border"], **kw)
        self._num = num

        self._accent = ctk.CTkFrame(self, width=3, height=1, fg_color=C["accent"], corner_radius=2)
        self._accent.pack(side="left", fill="y")

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(side="left", fill="both", expand=True)

        head = ctk.CTkFrame(body, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(11, 0))
        self.badge = ctk.CTkLabel(head, text=str(num), width=30, height=30,
                                  font=(F_UI, 12, "bold"), fg_color=C["accent_soft"],
                                  corner_radius=15, text_color=C["text"])
        self.badge.pack(side="left", padx=(0, 12))

        titles = ctk.CTkFrame(head, fg_color="transparent")
        titles.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(titles, text=title, font=(F_UI, 14, "bold"), height=21,
                     text_color=C["text"], anchor="w").pack(fill="x")
        if subtitle:
            ctk.CTkLabel(titles, text=subtitle, font=(F_UI, 10), height=15,
                         text_color=C["muted"], anchor="w").pack(fill="x")

        self.status = ctk.CTkLabel(head, text=f"  {tr('WAITING')}  ", height=22,
                                   font=(F_UI, 9, "bold"), fg_color=C["surface_alt"],
                                   corner_radius=8, text_color=C["muted"])
        self.status.pack(side="right")

        self.content = ctk.CTkFrame(body, fg_color="transparent", height=1)
        self.content.pack(fill="x", padx=16, pady=(8, 11))

    def set_status(self, text, color=None):
        if not text:
            self.status.configure(text=f"  {tr('WAITING')}  ", text_color=C["muted"],
                                  fg_color=C["surface_alt"])
            return
        bg = {C["ok"]: C["ok_soft"], C["warn"]: C["warn_soft"],
              C["err"]: C["err_soft"]}.get(color, C["surface_alt"])
        self.status.configure(text=f"  {text}  ", text_color=color or C["dim"], fg_color=bg)

    def mark_ok(self):
        self.badge.configure(fg_color=C["ok"], text="✓", text_color="#04110d")
        self._accent.configure(fg_color=C["ok"])
        self.configure(border_color=C["ok"])

    def mark_err(self):
        self.badge.configure(fg_color=C["err"], text="✕", text_color="#1a0508")
        self._accent.configure(fg_color=C["err"])
        self.configure(border_color=C["err"])

    def reset(self):
        self.badge.configure(fg_color=C["accent_soft"], text=str(self._num), text_color=C["text"])
        self._accent.configure(fg_color=C["accent"])
        self.configure(border_color=C["border"])
        self.set_status("")


# -- main app --
class ATVLoaderApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.app_state = AppState()
        self.app_state.zsign_path = find_zsign()
        self._busy = False
        self._pw_visible = False
        self._bar_visible = None

        self.title("ATVLoader")
        self.configure(fg_color=C["bg"])
        self.minsize(840, 620)
        self._place_window()
        self._set_window_icon()
        _ensure_bg_loop()
        self._build()
        self._check()
        self._refresh_actions()

    # -- chrome --
    def _place_window(self):
        scale = 1.0
        try:
            from customtkinter.windows.widgets.scaling.scaling_tracker import ScalingTracker
            scale = ScalingTracker.get_window_dpi_scaling(self) * ScalingTracker.window_scaling
        except Exception:
            pass
        sw = self.winfo_screenwidth() / scale
        sh = self.winfo_screenheight() / scale
        w = min(1040, sw - 60)
        h = min(710, sh - 90)
        x = max(0, (sw - w) / 2)
        y = max(0, (sh - h) / 2 - 10)
        self.geometry(f"{int(w)}x{int(h)}+{int(x)}+{int(y)}")

    def _set_window_icon(self):
        # A multi-size .ico gives Windows crisp pixels for the titlebar and taskbar.
        try:
            ico = _asset_path("icon.ico")
            if os.path.isfile(ico):
                self.iconbitmap(ico)
                return
        except Exception:
            pass
        try:
            from PIL import ImageTk
            sizes = (256, 128, 64, 48, 32, 16)
            imgs = [ImageTk.PhotoImage(_icon_image(s)) for s in sizes if _icon_image(s) is not None]
            if not imgs:
                return
            self._icon_imgs = imgs
            self.iconphoto(True, *imgs)
        except Exception:
            pass

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=24, pady=(14, 10))

        mark = _icon_image(128)
        if mark is not None:
            self._mark_img = ctk.CTkImage(light_image=mark, dark_image=mark, size=(46, 46))
            ctk.CTkLabel(hdr, text="", image=self._mark_img, width=46, height=46).pack(
                side="left", padx=(0, 14),
            )
        else:
            ctk.CTkLabel(hdr, text="▶", width=46, height=46, font=(F_UI, 17, "bold"),
                         fg_color=C["accent"], corner_radius=14,
                         text_color="#ffffff").pack(side="left", padx=(0, 14))

        titles = ctk.CTkFrame(hdr, fg_color="transparent")
        titles.pack(side="left")
        ctk.CTkLabel(titles, text="ATVLoader", font=(F_UI, 25, "bold"),
                     text_color=C["text"], anchor="w").pack(fill="x")
        ctk.CTkLabel(
            titles,
            text=f"{tr('Sideload tvOS apps from Windows — no Mac, no Xcode')}   ·   {tr('Mod. by WaPeR')}",
            font=(F_UI, 11), text_color=C["dim"], anchor="w",
        ).pack(fill="x")

        ctk.CTkLabel(hdr, text=f" v{__version__} ", width=56, height=26,
                     font=(F_MONO, 10, "bold"), text_color=C["accent_h"],
                     fg_color=C["accent_soft"], corner_radius=8).pack(side="right")

        chips = ctk.CTkFrame(hdr, fg_color="transparent")
        chips.pack(side="right", padx=(12, 12))
        self.chip_zsign = StatusChip(chips, "zsign")
        self.chip_zsign.pack(side="left", padx=(0, 8))
        self.chip_pmd = StatusChip(chips, "pymobiledevice3")
        self.chip_pmd.pack(side="left", padx=(0, 8))
        self.chip_admin = StatusChip(chips, "sudo" if platform.system() == "Linux" else "admin")
        self.chip_admin.pack(side="left")

        self.scroll = ctk.CTkScrollableFrame(
            self, fg_color="transparent",
            scrollbar_button_color=C["border"], scrollbar_button_hover_color=C["dim"],
        )
        self.scroll.pack(fill="both", expand=True, padx=24, pady=(0, 2))

        cols = ctk.CTkFrame(self.scroll, fg_color="transparent")
        cols.pack(fill="both", expand=True)
        cols.grid_columnconfigure(0, weight=1, uniform="col")
        cols.grid_columnconfigure(1, weight=1, uniform="col")

        self.col_left = ctk.CTkFrame(cols, fg_color="transparent")
        self.col_left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        self.col_right = ctk.CTkFrame(cols, fg_color="transparent")
        self.col_right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))

        for col, caption in ((self.col_left, tr("PREPARE THE APP")),
                             (self.col_right, tr("SEND IT TO YOUR APPLE TV"))):
            ctk.CTkLabel(col, text=caption, font=(F_UI, 9, "bold"),
                         text_color=C["muted"], anchor="w").pack(
                fill="x", padx=(16, 0), pady=(0, 6))

        self._s1()
        self._connector(self.col_left)
        self._s2()
        self.tips = TipsCard(self.col_left)
        self.tips.pack(fill="both", expand=True, pady=(10, 0))
        self._s3()
        self._connector(self.col_right)
        self._s4()

        self.logp = LogPanel(self.col_right)
        self.logp.pack(fill="both", expand=True, pady=(10, 0))

        self.prog = ctk.CTkProgressBar(self, height=4, corner_radius=2,
                                       fg_color=C["surface_alt"], progress_color=C["accent"],
                                       indeterminate_speed=1.2)
        self.prog.pack(fill="x", padx=24, pady=(6, 8))
        self.prog.set(0)

        self.bind("<Configure>", lambda e: self.after_idle(self._sync_scrollbar))
        self.scroll._parent_canvas.bind(
            "<Configure>", lambda e: self.after_idle(self._sync_scrollbar), add="+")
        self.scroll.bind(
            "<Configure>", lambda e: self.after_idle(self._sync_scrollbar), add="+")
        self.after(120, self._sync_scrollbar)
        self.after(450, self._sync_scrollbar)

    def _sync_scrollbar(self):
        """Blend the scrollbar into the background when the content fits."""
        try:
            bar = self.scroll._scrollbar
            needed = self.scroll._parent_canvas.yview() != (0.0, 1.0)
            if needed == self._bar_visible:
                return
            self._bar_visible = needed
            bar.configure(
                button_color=C["border"] if needed else C["bg"],
                fg_color=C["bg"], button_hover_color=C["dim"])
        except Exception:
            pass

    def _connector(self, parent):
        ctk.CTkFrame(parent, width=2, height=10, fg_color=C["border"],
                     corner_radius=1).pack(anchor="w", padx=(34, 0))

    # -- step 1: ipa --
    def _s1(self):
        self.step1 = StepCard(self.col_left, 1, tr("Select IPA"),
                              tr("Pick the tvOS app you want to install"))
        self.step1.pack(fill="x")
        self.ipa_fp = FilePicker(self.step1.content, tr("IPA file"),
                                 [(tr("IPA"), "*.ipa"), (tr("All files"), "*.*")],
                                 on_select=self._ipa_sel)
        self.ipa_fp.pack(fill="x")

    def _ipa_sel(self, p):
        self.app_state.ipa_path = p
        mb = os.path.getsize(p) / 1048576
        self.step1.set_status(f"{mb:.1f} MB", C["text"])
        self.step1.mark_ok()
        self.logp.append(tr("IPA: {name} ({size:.1f} MB)", name=Path(p).name, size=mb))
        try:
            with zipfile.ZipFile(p) as zf:
                for n in zf.namelist():
                    if n.endswith("Info.plist") and n.count("/") == 2:
                        info = plistlib.load(zf.open(n))
                        bid = info.get("CFBundleIdentifier", "?")
                        bn = info.get("CFBundleDisplayName", info.get("CFBundleName", "?"))
                        self.step1.set_status(_clip(str(bn), 22), C["text"])
                        self.logp.append(tr("  Bundle: {bundle}", bundle=bid))
                        break
        except Exception as e:
            log.debug(f"Could not read IPA metadata: {e}")

    # -- step 2: signing --
    def _s2(self):
        self.step2 = StepCard(self.col_left, 2, tr("Sign the app"),
                              tr("Use your Apple certificate and provisioning profile"))
        self.step2.pack(fill="x")

        self.p12_fp = FilePicker(self.step2.content, tr("Certificate (.p12)"),
                                 [(tr("P12"), "*.p12"), (tr("PFX"), "*.pfx"),
                                  (tr("All files"), "*.*")])
        self.p12_fp.pack(fill="x", pady=(0, 8))

        row = ctk.CTkFrame(self.step2.content, fg_color="transparent")
        row.pack(fill="x", pady=(0, 8))
        ctk.CTkLabel(row, text=tr("Password"), font=(F_UI, 11, "bold"), text_color=C["dim"],
                     width=104, anchor="w").pack(side="left", padx=(10, 8))
        self.pw = ctk.CTkEntry(row, show="•", font=(F_MONO, 12), fg_color=C["input"],
                               border_color=C["border"], text_color=C["text"], height=34,
                               corner_radius=8, placeholder_text=tr("leave blank if none"))
        self.pw.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.pw_toggle = _ghost_button(row, tr("Show"), self._toggle_pw, height=34,
                                       font_size=11, width=60)
        self.pw_toggle.pack(side="right")

        self.prov_fp = FilePicker(self.step2.content, tr("Provisioning profile"),
                                  [(tr("Provisioning"), "*.mobileprovision"),
                                   (tr("All files"), "*.*")])
        self.prov_fp.pack(fill="x", pady=(0, 8))

        row2 = ctk.CTkFrame(self.step2.content, fg_color="transparent")
        row2.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(row2, text=tr("Bundle ID"), font=(F_UI, 11, "bold"), text_color=C["dim"],
                     width=104, anchor="w").pack(side="left", padx=(10, 8))
        self.bid = ctk.CTkEntry(row2, font=(F_MONO, 12), fg_color=C["input"],
                                border_color=C["border"], text_color=C["text"], height=34,
                                corner_radius=8, placeholder_text=tr("com.example.app (optional)"))
        self.bid.pack(side="left", fill="x", expand=True)

        self.sign_btn = _primary_button(self.step2.content, tr("Sign IPA"), self._sign, height=42)
        self.sign_btn.pack(fill="x")

    # -- step 3: connect --
    def _s3(self):
        self.step3 = StepCard(self.col_right, 3, tr("Connect Apple TV"),
                              tr("Scan, pair with the PIN and open the tunnel"))
        self.step3.pack(fill="x")

        self.hint = ctk.CTkLabel(
            self.step3.content,
            text=tr("Pair every session. On Apple TV: Settings → Remotes and Devices → "
                    "Remote App and Devices."),
            font=(F_UI, 10), text_color=C["muted"], anchor="w",
            justify="left", wraplength=340)
        self.hint.pack(fill="x", pady=(0, 10))
        self.step3.content.bind(
            "<Configure>",
            lambda e: self.hint.configure(
                wraplength=max(160, int(e.width / self.hint._get_widget_scaling()) - 4)))

        sel_row = ctk.CTkFrame(self.step3.content, fg_color="transparent")
        sel_row.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(sel_row, text=tr("Device"), font=(F_UI, 11, "bold"), text_color=C["dim"],
                     width=62, anchor="w").pack(side="left", padx=(2, 8))
        self.dev_dropdown = ctk.CTkOptionMenu(
            sel_row, values=[tr("No devices — click Scan")],
            font=(F_MONO, 11), fg_color=C["input"], button_color=C["accent"],
            button_hover_color=C["accent_h"], dropdown_fg_color=C["surface"],
            dropdown_hover_color=C["surface_alt"], text_color=C["text"],
            dropdown_text_color=C["text"], corner_radius=8, height=34,
            command=self._on_device_selected,
        )
        self.dev_dropdown.pack(side="left", fill="x", expand=True)

        buttons = ctk.CTkFrame(self.step3.content, fg_color="transparent")
        buttons.pack(fill="x")
        self.scan_b = _ghost_button(buttons, tr("1. Scan"), self._scan)
        self.scan_b.pack(side="left", fill="x", expand=True, padx=(0, 5))
        self.pair_b = _ghost_button(buttons, tr("2. Pair"), self._pair)
        self.pair_b.pack(side="left", fill="x", expand=True, padx=(5, 0))
        self.tun_b = _primary_button(self.step3.content, tr("3. Start Tunnel"), self._tunnel,
                                     height=34, font_size=12)
        self.tun_b.pack(fill="x", pady=(8, 0))

    # -- step 4: install --
    def _s4(self):
        self.step4 = StepCard(self.col_right, 4, tr("Install to Apple TV"),
                              tr("Send the signed app over the tunnel"))
        self.step4.pack(fill="x")
        self.inst_btn = _primary_button(self.step4.content, tr("Install App"),
                                        self._install, height=46, font_size=15)
        self.inst_btn.pack(fill="x")

    # -- environment check --
    def _check(self):
        s = self.app_state
        if s.zsign_path:
            self.chip_zsign.set("ok")
            self.logp.append(f"zsign: {s.zsign_path}")
        else:
            self.chip_zsign.set("err", tr("zsign missing"))
            hint = ("zsign not found — install it on PATH or place it in bin/" if platform.system() == "Linux"
                    else "zsign not found — place zsign.exe next to ATVLoader.exe")
            self.logp.append(tr(hint), "warning")

        if importlib.util.find_spec("pymobiledevice3"):
            self.chip_pmd.set("ok")
            self.logp.append("pymobiledevice3 OK")
        else:
            self.chip_pmd.set("err", tr("pymobiledevice3 missing"))
            hint = ("pymobiledevice3 missing — run ./run-linux.sh" if platform.system() == "Linux"
                    else "pymobiledevice3 missing — run SETUP_DEPS.bat")
            self.logp.append(tr(hint), "error")

        if importlib.util.find_spec("zeroconf"):
            self.logp.append("zeroconf OK")
        else:
            self.logp.append(tr("zeroconf missing"), "warning")

        self.logp.append(tr("Platform: {platform}", platform=platform.system()))
        if platform.system() == "Linux":
            if shutil.which("sudo"):
                self.chip_admin.set("ok")
            else:
                self.chip_admin.set("err", tr("sudo missing"))
        elif is_admin():
            self.chip_admin.set("ok")
            self.logp.append(tr("Running as Administrator ✓"), "success")
        else:
            self.chip_admin.set("err", tr("not admin"))
            self.logp.append(tr("NOT running as admin — tunnel step will fail! Restart as admin."), "warning")
        self.logp.append(tr("Pair every session: Scan → Pair → Tunnel → Install."))

    def _refresh_actions(self):
        s = self.app_state
        dev = s.selected_device
        self.pair_b.configure(state="normal" if dev else "disabled")
        if s.rsd_address and s.rsd_port:
            self.tun_b.configure(state="normal")
        else:
            self.tun_b.configure(
                state="normal" if dev else "disabled",
                fg_color=C["accent"] if dev else C["accent_soft"],
                text_color_disabled=C["dim"],
            )
        ready = bool(s.signed_ipa_path and s.rsd_address and s.rsd_port)
        self.inst_btn.configure(
            state="normal" if ready else "disabled",
            fg_color=C["accent"] if ready else C["accent_soft"],
            text_color_disabled=C["dim"],
        )

    def _set_busy(self, busy):
        self._busy = busy
        if busy:
            self.prog.configure(mode="indeterminate")
            self.prog.start()
        else:
            self.prog.stop()
            self.prog.configure(mode="determinate")
            self.prog.set(0)

    def _t(self, fn, *a):
        threading.Thread(target=fn, args=a, daemon=True).start()

    def _l(self, m, lv="info"):
        self.after(0, lambda: self.logp.append(m, lv))

    def _ask_pin(self):
        """Show the PIN dialog on the UI thread and block the worker until answered."""
        pin_result = [None]
        pin_event = threading.Event()

        def show():
            dialog = PinDialog(self)
            pin_result[0] = dialog.get_pin()
            pin_event.set()

        self.after(0, show)
        pin_event.wait(120)
        return pin_result[0]

    def _toggle_pw(self):
        self._pw_visible = not self._pw_visible
        self.pw.configure(show="" if self._pw_visible else "•")
        self.pw_toggle.configure(text=tr("Hide") if self._pw_visible else tr("Show"))

    # ── sign ──
    def _sign(self):
        s = self.app_state
        ipa, p12, pw, prov = s.ipa_path, self.p12_fp.get_path(), self.pw.get(), self.prov_fp.get_path()
        bid = self.bid.get().strip() or None
        if not ipa:
            return messagebox.showwarning(tr("Missing"), tr("Select an IPA first"))
        if not p12:
            return messagebox.showwarning(tr("Missing"), tr("Select a .p12 certificate"))
        if not prov:
            return messagebox.showwarning(tr("Missing"), tr("Select a provisioning profile"))
        if not s.zsign_path:
            error = "zsign executable not found" if platform.system() == "Linux" else "zsign.exe not found"
            return messagebox.showerror(tr("Missing"), tr(error))

        out = os.path.join(s.output_dir, f"signed_{Path(ipa).stem}.ipa")
        self.sign_btn.configure(state="disabled", text=tr("Signing..."))
        self.step2.reset()
        self.step2.set_status(tr("Signing..."), C["warn"])
        self._set_busy(True)

        def do():
            self._l(tr("Signing..."))
            ok, msg = sign_ipa(ipa, p12, pw, prov, out, s.zsign_path,
                               bundle_id=bid, progress_callback=self._l)

            def finish():
                self._set_busy(False)
                self.sign_btn.configure(state="normal", text=tr("Sign IPA"))
                if ok:
                    s.signed_ipa_path = out
                    self.step2.mark_ok()
                    self.step2.set_status(tr("Signed ✓"), C["ok"])
                    self._l(tr("Signed: {path}", path=out), "success")
                else:
                    self.step2.mark_err()
                    self.step2.set_status(tr("Failed"), C["err"])
                    self._l(tr("Failed: {message}", message=msg), "error")
                self._refresh_actions()

            self.after(0, finish)

        self._t(do)

    # ── device selected ──
    def _on_device_selected(self, choice):
        for d in self.app_state.discovered_devices:
            label = f"{d.name}  ({d.address})"
            if label == choice:
                self.app_state.selected_device = d
                self._l(tr("Selected: {name} at {address}:{port}",
                           name=d.name, address=d.address, port=d.port))
                break
        self._refresh_actions()

    # ── scan ──
    def _scan(self):
        self.scan_b.configure(state="disabled", text=tr("Scanning..."))
        self.pair_b.configure(text=tr("2. Pair"), border_color=C["border"], text_color=C["text"])
        self.step3.reset()
        self.step3.set_status(tr("Scanning..."), C["warn"])
        self._set_busy(True)

        def do():
            self._l(tr("Scanning..."))
            devs = discover_apple_tvs(timeout=8.0, progress_callback=self._l)
            self.app_state.discovered_devices = devs

            def up():
                if devs:
                    labels = [f"{d.name}  ({d.address})" for d in devs]
                    self.dev_dropdown.configure(values=labels)
                    self.dev_dropdown.set(labels[0])
                    self.app_state.selected_device = devs[0]
                    self.step3.set_status(tr("{count} found", count=len(devs)), C["ok"])
                else:
                    self.dev_dropdown.configure(values=[tr("No devices found")])
                    self.dev_dropdown.set(tr("No devices found"))
                    self.app_state.selected_device = None
                    self.step3.set_status(tr("No devices"), C["warn"])
                self.scan_b.configure(state="normal", text=tr("1. Scan"))
                self._set_busy(False)
                self._refresh_actions()

            self.after(0, up)

        self._t(do)

    # ── pair ──
    def _pair(self):
        dev = self.app_state.selected_device
        if not dev:
            return messagebox.showwarning(tr("No device"), tr("Scan for devices first"))
        self.pair_b.configure(state="disabled", text=tr("Pairing..."))
        self.step3.set_status(tr("Pairing..."), C["warn"])
        self._set_busy(True)

        def do():
            self._l(tr("Pairing with {name}...", name=dev.name))
            ok, msg = pair_device(dev, pin_callback=self._ask_pin, progress_callback=self._l)

            def finish():
                self._set_busy(False)
                if ok:
                    dev.paired = True
                    self.pair_b.configure(text=tr("Paired ✓"), border_color=C["ok"], text_color=C["ok"])
                    self.step3.set_status(tr("Paired"), C["ok"])
                    self._l(msg, "success")
                else:
                    self.pair_b.configure(text=tr("2. Pair"), border_color=C["border"],
                                          text_color=C["text"])
                    self.step3.set_status(tr("Pairing failed"), C["err"])
                    self._l(msg, "error")
                self._refresh_actions()

            self.after(0, finish)

        self._t(do)

    # ── tunnel ──
    def _tunnel(self):
        if platform.system() == "Linux":
            if not is_admin() and not shutil.which("sudo"):
                messagebox.showwarning(tr("Admin Required"), tr("sudo is required to start the tunnel on Linux."))
                return
            if not is_admin():
                self._l(tr("If sudo asks for a password, enter it in the terminal running ATVLoader."), "warning")
        elif not is_admin():
            messagebox.showwarning(
                tr("Admin Required"),
                tr("Tunnel requires Administrator privileges.\n\n"
                   "Close ATVLoader, right-click the .exe, and select 'Run as administrator'."))
            return

        if platform.system() == "Linux":
            _terminate_process(self.app_state.tunnel_proc)
            self.app_state.tunnel_proc = None
            self.app_state.rsd_address = self.app_state.rsd_port = None
        self.tun_b.configure(state="disabled", text=tr("Starting..."))
        self.step3.set_status(tr("Connecting..."), C["warn"])
        self._set_busy(True)
        dev = self.app_state.selected_device

        def do():
            self._l(tr("Starting tunnel..."))
            udid = dev.identifier if dev else None
            ok, msg, proc, addr, port = start_tunnel(udid=udid, progress_callback=self._l)

            # Auto-heal pairing records created before altIRK support: they
            # cannot be matched over Bonjour and make the tunnel fail.
            if not ok and msg == STALE_PAIRING:
                self._l(tr("Outdated pairing record found — repairing automatically..."), "warning")
                if dev:
                    self._l(tr("Your Apple TV will show a PIN. Enter it to re-pair."), "warning")
                    ok_pair, msg_pair = pair_device(dev, pin_callback=self._ask_pin,
                                                    progress_callback=self._l)
                    if ok_pair:
                        dev.paired = True
                        self._l(tr("{message} Retrying tunnel...", message=msg_pair), "success")
                        ok, msg, proc, addr, port = start_tunnel(udid=udid,
                                                                 progress_callback=self._l)
                    else:
                        msg = tr("Pairing failed: {error}", error=msg_pair)
                else:
                    removed = clear_stale_pair_records()
                    self._l(tr("Removed {count} outdated pairing record(s). Scan and Pair again, then Start Tunnel.",
                               count=removed), "warning")
                    msg = tr("No device selected for automatic re-pairing")

            def finish():
                self._set_busy(False)
                if ok:
                    self.app_state.tunnel_proc = proc
                    self.app_state.rsd_address = addr
                    self.app_state.rsd_port = port
                    self.step3.mark_ok()
                    self.step3.set_status(tr("Connected"), C["ok"])
                    self.tun_b.configure(text=tr("Tunnel Active ✓"), fg_color=C["ok"],
                                         hover_color=C["ok"], text_color="#04110d")
                    self._l(msg, "success")
                else:
                    self.step3.set_status(tr("Tunnel failed"), C["err"])
                    self.tun_b.configure(text=tr("3. Start Tunnel"))
                    self._l(msg, "error")
                self._refresh_actions()

            self.after(0, finish)

        self._t(do)

    # ── install ──
    def _install(self):
        s = self.app_state
        if not s.signed_ipa_path or not os.path.isfile(s.signed_ipa_path):
            return messagebox.showwarning(tr("Missing"), tr("Sign an IPA first (Step 2)"))
        if not s.rsd_address or not s.rsd_port:
            return messagebox.showwarning(tr("No tunnel"), tr("Start a tunnel first (Step 3)"))

        self.inst_btn.configure(state="disabled", text=tr("Installing..."))
        self.step4.reset()
        self.step4.set_status(tr("Installing..."), C["warn"])
        self._set_busy(True)

        def do():
            self._l(tr("Installing to Apple TV..."))
            ok, msg = install_ipa(s.signed_ipa_path, s.rsd_address, s.rsd_port,
                                  progress_callback=self._l)

            def finish():
                self._set_busy(False)
                self.inst_btn.configure(state="normal", text=tr("Install App"))
                if ok:
                    self.step4.mark_ok()
                    self.step4.set_status(tr("Installed ✓"), C["ok"])
                    self._l(msg, "success")
                    self._l(tr("Check your Apple TV!"), "success")
                else:
                    self.step4.mark_err()
                    self.step4.set_status(tr("Failed"), C["err"])
                    self._l(msg, "error")
                self._refresh_actions()

            self.after(0, finish)

        self._t(do)

    def destroy(self):
        _terminate_process(self.app_state.tunnel_proc)
        if _bg_loop and _bg_loop.is_running():
            _bg_loop.call_soon_threadsafe(_bg_loop.stop)
        super().destroy()


if __name__ == "__main__":
    ATVLoaderApp().mainloop()
