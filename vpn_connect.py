import subprocess
import time
import socket
import os
import re
import sys
import ctypes
import signal
import atexit
import json
import logging
import logging.handlers
import threading
import base64
import hashlib
import ipaddress
import datetime
import zipfile
import shutil
import functools
import secrets
import ssl
from typing import Optional, List, Tuple
from urllib import request, error
from urllib.parse import quote, urlparse

import ctypes.wintypes as wt

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QLineEdit, QListWidget, QListWidgetItem, QFrame,
    QScrollArea, QTextEdit, QMessageBox, QSystemTrayIcon, QMenu,
    QCheckBox, QDialog, QFormLayout, QDialogButtonBox, QComboBox,
    QTabWidget, QSizePolicy, QGridLayout, QGraphicsDropShadowEffect,
    QStackedWidget, QProgressBar, QButtonGroup,
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QObject, QSize, QRectF, QPointF
from PyQt6.QtGui import (
    QFont, QColor, QPainter, QAction, QPixmap, QIcon,
    QPen, QBrush, QLinearGradient, QKeySequence, QShortcut, QPolygonF,
)

def make_font(family: str, size: float, weight: QFont.Weight = QFont.Weight.Normal) -> QFont:
    """QFont mit (auch gebrochener) Punktgröße – QFont() akzeptiert im Konstruktor nur int."""
    f = QFont(family)
    f.setPointSizeF(float(size))
    f.setWeight(weight)
    return f

# =============================================================================
#  KONFIGURATION
# =============================================================================

APP_VERSION = "6.1.1"
APP_EXE_NAME = "VPN_Connect.exe"
GITHUB_REPO = "JonasHofer01/VPN-Connect"   # owner/repo

CONFIG_BASE = r"C:\Program Files\WireGuard\Data\Configurations"
# IP und Port werden aus vpn_settings.json geladen (nicht hardcodiert)
TARGET_IP = ""
TARGET_PORT = 8090

# Konsole verstecken
if sys.platform == "win32":
    try:
        ctypes.windll.kernel32.FreeConsole()
    except Exception:
        pass
    # Nach FreeConsole sind stdout/stderr Handles ungueltig → umleiten
    try:
        if sys.stdout is None or sys.stdout.closed:
            sys.stdout = open(os.devnull, "w")
        if sys.stderr is None or sys.stderr.closed:
            sys.stderr = open(os.devnull, "w")
    except Exception:
        pass

SW_HIDE = 0
CREATE_NO_WINDOW = 0x08000000
STARTUPINFO = subprocess.STARTUPINFO()
STARTUPINFO.dwFlags |= subprocess.STARTF_USESHOWWINDOW
STARTUPINFO.wShowWindow = SW_HIDE

# =============================================================================
#  LOGGING
# =============================================================================

if getattr(sys, 'frozen', False):
    _base_dir = os.path.dirname(sys.executable)
else:
    _base_dir = os.path.dirname(os.path.abspath(__file__))

log_file = os.path.join(_base_dir, "vpn_debug.log")

_dpapi_warned = False


def _setup_logging():
    logger = logging.getLogger("vpn_connect")
    logger.setLevel(logging.DEBUG)
    if logger.handlers:
        return logger
    try:
        handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    except Exception:
        logging.basicConfig(filename=log_file, level=logging.DEBUG,
                            format="%(asctime)s - %(levelname)s - %(message)s")
        logger = logging.getLogger("vpn_connect")
    logger.propagate = False
    return logger


logger = _setup_logging()

_app: Optional["VPNApp"] = None
_mutex: Optional[object] = None



def log(msg: str, level: str = "info") -> None:
    getattr(logger, level, logger.info)(msg)
    if _app:
        _app.sig.log_signal.emit(msg)
        if level in ("warning", "error"):
            title = "Warnung" if level == "warning" else "Fehler"
            _app.sig.alert_signal.emit(title, msg, level)


# =============================================================================
#  SECURITY / DPAPI
# =============================================================================

_settings_lock = threading.Lock()

if sys.platform == "win32":
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wt.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_byte))]
else:
    DATA_BLOB = None


def _dpapi_protect(text: str) -> str:
    """Schuetzt Klartext mit Windows DPAPI und gibt Base64 zurueck."""
    if not text or sys.platform != "win32":
        return ""
    try:
        data = text.encode("utf-8")
        blob_in = DATA_BLOB(len(data), ctypes.cast(
            ctypes.create_string_buffer(data), ctypes.POINTER(ctypes.c_byte)))
        blob_out = DATA_BLOB()

        if ctypes.windll.crypt32.CryptProtectData(
                ctypes.byref(blob_in), None, None, None, None, 0,
                ctypes.byref(blob_out)):
            buf = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
            return base64.b64encode(buf).decode("ascii")
    except Exception:
        global _dpapi_warned
        if not _dpapi_warned:
            log("DPAPI Schutz fehlgeschlagen – Passwörter werden nicht gespeichert.", "warning")
            _dpapi_warned = True
    return ""


def _dpapi_unprotect(token: str) -> str:
    """Entschluesselt DPAPI-geschuetzten Base64-Blob. Liefert '' bei Fehler."""
    if not token or sys.platform != "win32":
        return ""
    try:
        raw = base64.b64decode(token.encode("ascii"))
        blob_in = DATA_BLOB(len(raw), ctypes.cast(
            ctypes.create_string_buffer(raw), ctypes.POINTER(ctypes.c_byte)))
        blob_out = DATA_BLOB()
        if ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(blob_in), None, None, None, None, 0,
                ctypes.byref(blob_out)):
            buf = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            ctypes.windll.kernel32.LocalFree(blob_out.pbData)
            return buf.decode("utf-8")
    except Exception:
        pass
    return ""


# =============================================================================
#  VALIDIERUNG & SICHERE HILFSFUNKTIONEN
# =============================================================================

_TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9_=+.\-]{1,32}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$")
_SCRIPT_DIRECTIVE_RE = re.compile(
    r"^\s*(PreUp|PostUp|PreDown|PostDown)\s*=", re.IGNORECASE | re.MULTILINE)
_ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._\- ]{1,100}\.exe$")

# Nur diese Hosts liefern GitHub-Release-Dateien aus (inkl. Weiterleitung auf das CDN)
_UPDATE_HOSTS = frozenset({
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
})
_MAX_API_BYTES = 5 * 1024 * 1024
_MAX_UPDATE_BYTES = 300 * 1024 * 1024
_MAX_CONF_BYTES = 64 * 1024


def _make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass
    return ctx


_SSL_CTX = _make_ssl_context()


class _NoRedirect(request.HTTPRedirectHandler):
    """Verhindert, dass Bearer-Tokens per Redirect an fremde Hosts weitergereicht werden."""

    def redirect_request(self, *args, **kwargs):
        return None


_NO_REDIRECT_OPENER = request.build_opener(
    _NoRedirect, request.HTTPSHandler(context=_SSL_CTX))


def _is_valid_tunnel_name(name: str) -> bool:
    """WireGuard erlaubt nur [A-Za-z0-9_=+.-], max. 32 Zeichen."""
    return bool(_TUNNEL_NAME_RE.match(name or ""))


def _is_valid_host(host: str) -> bool:
    host = (host or "").strip()
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(_HOSTNAME_RE.match(host))


def _is_valid_rdp_target(target: str) -> bool:
    """IP/Hostname, optional mit :Port (verhindert Argument-/Datei-Injection)."""
    target = (target or "").strip()
    if not target:
        return False
    if _is_valid_host(target):
        return True
    host, sep, port = target.rpartition(":")
    return (bool(sep) and port.isdigit() and 0 < int(port) < 65536
            and ":" not in host and _is_valid_host(host))


def _is_http_url(url: str) -> bool:
    try:
        u = urlparse(url or "")
    except ValueError:
        return False
    return u.scheme in ("http", "https") and bool(u.hostname)


def _warn_if_cleartext_public(url: str) -> None:
    try:
        u = urlparse(url)
        if u.scheme != "http" or not u.hostname:
            return
        ip = ipaddress.ip_address(u.hostname)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            log("UpSnap: Unverschlüsselte HTTP-Verbindung zu einer öffentlichen Adresse – "
                "Zugangsdaten würden im Klartext übertragen.", "warning")
    except ValueError:
        pass  # Hostname statt IP – nicht bewertbar


def _ps_quote(value: str) -> str:
    """PowerShell-Literal in einfachen Anführungszeichen (keine Variablen-/Befehlsexpansion)."""
    return "'" + str(value).replace("'", "''") + "'"


def _clean_tag(tag: str) -> str:
    return re.sub(r"[^0-9A-Za-z.\-+_]", "", str(tag or ""))[:32]


def _safe_asset_name(name: str, fallback: str = "VPN_Connect_update.exe") -> str:
    base = os.path.basename(str(name or "").replace("\\", "/"))
    return base if _ASSET_NAME_RE.match(base) else fallback


def _is_trusted_update_url(url: str, require_repo_path: bool = False) -> bool:
    try:
        u = urlparse(url or "")
    except ValueError:
        return False
    host = (u.hostname or "").lower()
    if u.scheme != "https" or host not in _UPDATE_HOSTS or u.username or u.password:
        return False
    if require_repo_path:
        return (host == "github.com" and
                u.path.lower().startswith(f"/{GITHUB_REPO.lower()}/releases/download/"))
    return True


def _validate_config_file(path: str) -> Tuple[bool, str]:
    """Prüft eine WireGuard-Konfiguration vor der Installation als Dienst."""
    if not path or path.startswith("\\\\"):
        return False, "Konfiguration muss auf einem lokalen Laufwerk liegen (kein UNC-Pfad)."
    if not os.path.isfile(path):
        return False, f"Konfigurationsdatei nicht gefunden: {path}"
    if path.endswith(".conf.dpapi"):
        return True, ""          # von WireGuard selbst verschlüsselt und verwaltet
    try:
        if os.path.getsize(path) > _MAX_CONF_BYTES:
            return False, "Konfigurationsdatei ist unplausibel groß – abgebrochen."
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError as e:
        return False, f"Konfiguration nicht lesbar: {e}"
    m = _SCRIPT_DIRECTIVE_RE.search(content)
    if m:
        return False, (f"Die Konfiguration enthält '{m.group(1)}'-Skripte und wird aus "
                       f"Sicherheitsgründen nicht automatisch als Dienst installiert.")
    return True, ""


# ── Windows-Dienststatus ohne Subprozess (schnell, kein UI-Ruckeln) ───────────

class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [("dwServiceType", wt.DWORD), ("dwCurrentState", wt.DWORD),
                ("dwControlsAccepted", wt.DWORD), ("dwWin32ExitCode", wt.DWORD),
                ("dwServiceSpecificExitCode", wt.DWORD), ("dwCheckPoint", wt.DWORD),
                ("dwWaitHint", wt.DWORD)]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [("Flags", wt.DWORD), ("Type", wt.DWORD),
                ("TargetName", wt.LPWSTR), ("Comment", wt.LPWSTR),
                ("LastWritten", wt.FILETIME), ("CredentialBlobSize", wt.DWORD),
                ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                ("Persist", wt.DWORD), ("AttributeCount", wt.DWORD),
                ("Attributes", ctypes.c_void_p), ("TargetAlias", wt.LPWSTR),
                ("UserName", wt.LPWSTR)]


_ADVAPI = None


def _advapi():
    global _ADVAPI
    if _ADVAPI is None:
        a = ctypes.WinDLL("advapi32", use_last_error=True)
        a.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
        a.OpenSCManagerW.restype = ctypes.c_void_p
        a.OpenServiceW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, wt.DWORD]
        a.OpenServiceW.restype = ctypes.c_void_p
        a.QueryServiceStatus.argtypes = [ctypes.c_void_p, ctypes.POINTER(_SERVICE_STATUS)]
        a.QueryServiceStatus.restype = wt.BOOL
        a.CloseServiceHandle.argtypes = [ctypes.c_void_p]
        a.CloseServiceHandle.restype = wt.BOOL
        a.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wt.DWORD]
        a.CredWriteW.restype = wt.BOOL
        a.CredDeleteW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD]
        a.CredDeleteW.restype = wt.BOOL
        _ADVAPI = a
    return _ADVAPI


def _scm_service_state(service_name: str) -> Optional[str]:
    """RUNNING / STOPPED / UNKNOWN, '' wenn der Dienst nicht existiert,
    None wenn die API nicht nutzbar ist (→ Fallback auf 'sc query')."""
    if sys.platform != "win32":
        return None
    try:
        a = _advapi()
        scm = a.OpenSCManagerW(None, None, 0x0001)           # SC_MANAGER_CONNECT
        if not scm:
            return None
        try:
            svc = a.OpenServiceW(scm, service_name, 0x0004)  # SERVICE_QUERY_STATUS
            if not svc:
                return "" if ctypes.get_last_error() == 1060 else None  # DOES_NOT_EXIST
            try:
                st = _SERVICE_STATUS()
                if not a.QueryServiceStatus(svc, ctypes.byref(st)):
                    return None
                if st.dwCurrentState == 4:
                    return "RUNNING"
                if st.dwCurrentState == 1:
                    return "STOPPED"
                return "UNKNOWN"
            finally:
                a.CloseServiceHandle(svc)
        finally:
            a.CloseServiceHandle(scm)
    except Exception:
        return None


# ── Anmeldedaten für RDP ohne Passwort in der Kommandozeile ───────────────────

def _cred_write(target: str, username: str, password: str) -> bool:
    """Schreibt einen Eintrag in den Windows-Tresor (wie 'cmdkey /add', aber ohne
    dass das Passwort in der Prozess-Kommandozeile auftaucht)."""
    if sys.platform != "win32":
        return False
    try:
        a = _advapi()
        blob = password.encode("utf-16-le")
        buf = ctypes.create_string_buffer(blob, len(blob))
        cred = _CREDENTIALW()
        cred.Type = 2                      # CRED_TYPE_DOMAIN_PASSWORD (wie cmdkey)
        cred.TargetName = target
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = 2                   # CRED_PERSIST_LOCAL_MACHINE (wie cmdkey)
        cred.UserName = username
        ok = bool(a.CredWriteW(ctypes.byref(cred), 0))
        ctypes.memset(buf, 0, len(blob))
        return ok
    except Exception:
        return False


def _cred_remove(target: str) -> None:
    try:
        if sys.platform == "win32" and _advapi().CredDeleteW(target, 2, 0):
            return
    except Exception:
        pass
    try:
        _run_silent(["cmdkey", f"/delete:{target}"], capture_output=True, timeout=10)
    except Exception:
        pass


# ── Dateirechte & Admin-only Arbeitsverzeichnis ───────────────────────────────

def _restrict_file_acl(path: str, container: bool = False) -> bool:
    """Beschränkt eine Datei/einen Ordner auf SYSTEM + Administratoren (best effort)."""
    if sys.platform != "win32":
        return False
    suffix = "(OI)(CI)F" if container else "F"
    try:
        r = _run_silent(["icacls", path, "/inheritance:r", "/grant:r",
                         f"*S-1-5-18:{suffix}", f"*S-1-5-32-544:{suffix}"],
                        capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _secure_work_dir_path() -> str:
    return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"),
                        "VPN_Connect", "work")


_secure_dir_ok: Optional[str] = None


def _secure_work_dir() -> str:
    """Arbeitsverzeichnis, das nur Administratoren beschreiben dürfen. Update-Dateien
    und Skripte liegen hier statt in %TEMP% – dort könnte ein nicht erhöhter Prozess
    sie zwischen Prüfung und (erhöhter) Ausführung austauschen."""
    global _secure_dir_ok
    if _secure_dir_ok and os.path.isdir(_secure_dir_ok):
        return _secure_dir_ok
    path = _secure_work_dir_path()
    try:
        os.makedirs(path, exist_ok=True)
        if sys.platform != "win32" or _restrict_file_acl(path, container=True):
            _secure_dir_ok = path
            return path
        logger.warning("ACL für Arbeitsverzeichnis konnte nicht gesetzt werden – nutze %TEMP%.")
    except Exception as e:
        logger.warning(f"Arbeitsverzeichnis nicht verfügbar: {e}")
    return os.environ.get("TEMP", _base_dir)


# =============================================================================
#  ADMIN
# =============================================================================

def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def run_as_admin() -> bool:
    if sys.platform != "win32":
        return False
    if getattr(sys, "frozen", False):
        args = sys.argv[1:]
    else:
        args = [os.path.abspath(sys.argv[0]), *sys.argv[1:]]
    try:
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, subprocess.list2cmdline(args),
            _base_dir, 1)
    except Exception as e:
        log(f"Admin-Neustart fehlgeschlagen: {e}", "error")
        return False
    if result <= 32:
        log(f"Admin-Neustart fehlgeschlagen (ShellExecuteW={result}).", "error")
        return False
    return True


# =============================================================================
#  HILFSFUNKTIONEN
# =============================================================================

_EXE_CACHE: dict = {}


def _resolve_executable(name: str) -> str:
    """Löst Programmnamen bevorzugt in vertrauenswürdigen Systemordnern auf.
    Die App läuft mit Administratorrechten: ein Treffer im PATH oder im aktuellen
    Verzeichnis darf deshalb nie Vorrang vor System32 / WireGuard haben."""
    if not name:
        return ""
    if os.path.isabs(name):
        return name
    cached = _EXE_CACHE.get(name)
    if cached:
        return cached

    sys_root = os.environ.get("SystemRoot", "C:\\Windows")
    prog_files = os.environ.get("ProgramFiles", "C:\\Program Files")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")

    stem = name if name.lower().endswith(".exe") else name + ".exe"
    trusted_dirs = [
        os.path.join(sys_root, "System32"),
        os.path.join(sys_root, "Sysnative"),   # 32-bit Prozess → 64-bit Tools
        os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0"),
        sys_root,
        os.path.join(prog_files, "WireGuard"),
        os.path.join(prog_files_x86, "WireGuard"),
    ]
    for d in trusted_dirs:
        p = os.path.join(d, stem)
        if os.path.isfile(p):
            _EXE_CACHE[name] = p
            return p

    # Letzter Ausweg: PATH – aber niemals Treffer aus dem Arbeits- oder Programmordner
    found = shutil.which(name)
    if found:
        found_dir = os.path.normcase(os.path.dirname(os.path.abspath(found)))
        blocked = {os.path.normcase(os.getcwd()), os.path.normcase(_base_dir)}
        if found_dir not in blocked:
            _EXE_CACHE[name] = found
            return found
        logger.warning(f"PATH-Treffer für '{name}' im Programm-/Arbeitsordner ignoriert: {found}")
    return name


def _run_silent(cmd: list, **kw) -> subprocess.CompletedProcess:
    if cmd:
        cmd[0] = _resolve_executable(cmd[0])
    return subprocess.run(cmd, startupinfo=STARTUPINFO,
                          creationflags=CREATE_NO_WINDOW, **kw)


def _default_gateway() -> Optional[str]:
    """Best effort Default-Gateway (IPv4) via 'route print'."""
    try:
        r = _run_silent(["route", "print", "0.0.0.0"],
                        capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0] == "0.0.0.0":
                return parts[2]
    except Exception:
        pass
    return None


def _parse_networks(items: List[str]) -> List[ipaddress._BaseNetwork]:
    nets = []
    for item in items:
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                nets.append(ipaddress.ip_network(item, strict=False))
            else:
                try:
                    nets.append(ipaddress.ip_network(item + "/32", strict=False))
                except ValueError:
                    # DNS resolution for domains
                    ip = socket.gethostbyname(item)
                    nets.append(ipaddress.ip_network(ip + "/32", strict=False))
        except Exception as e:
            log(f"Konnte Netzwerk/Domain '{item}' nicht parsen: {e}", "warning")
            continue
    return nets


def extract_tunnel_name(config_path: str) -> str:
    fn = os.path.basename(config_path)
    return fn[:-11] if fn.endswith(".conf.dpapi") else os.path.splitext(fn)[0]


# =============================================================================
#  WIREGUARD
# =============================================================================

_we_installed_tunnel = False


def collect_all_configs() -> List[Tuple[str, str]]:
    configs: List[Tuple[str, str]] = []
    try:
        for f in os.listdir(_base_dir):
            if f.endswith(".conf") and not f.endswith(".conf.dpapi"):
                configs.append((f"{f}  (lokal)", os.path.join(_base_dir, f)))
    except Exception:
        pass
    if os.path.exists(CONFIG_BASE):
        try:
            for f in sorted(os.listdir(CONFIG_BASE)):
                if f.endswith(".conf.dpapi"):
                    configs.append((f[:-11] + "  (System)",
                                    os.path.join(CONFIG_BASE, f)))
        except Exception as e:
            log(f"Scan-Fehler: {e}", "error")
    return configs


def _service_state(tunnel_name: str) -> str:
    if not _is_valid_tunnel_name(tunnel_name):
        return ""
    sn = f"WireGuardTunnel${tunnel_name}"
    fast = _scm_service_state(sn)
    if fast is not None:
        return fast
    try:
        r = _run_silent(["sc", "query", sn],
                        capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return ""
        for line in r.stdout.splitlines():
            if "STATE" in line:
                if "RUNNING" in line:
                    return "RUNNING"
                if "STOPPED" in line:
                    return "STOPPED"
        return "UNKNOWN"
    except Exception:
        return ""


def wait_for_tunnel(tunnel_name: str, timeout: int = 30) -> bool:
    log(f"Warte auf Tunnel '{tunnel_name}' (max {timeout}s)...")
    start = time.time()
    while time.time() - start < timeout:
        if _cancel_event.is_set():
            log("Tunnel-Warten abgebrochen.", "warning")
            return False
        try:
            if _service_state(tunnel_name) != "RUNNING":
                raise RuntimeError("not running")
            r = _run_silent(["netsh", "interface", "show", "interface"],
                            capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                if tunnel_name in line and ("Connected" in line or "Verbunden" in line):
                    log(f"Tunnel '{tunnel_name}' ist aktiv.")
                    return True
        except Exception:
            pass
        elapsed = int(time.time() - start)
        log(f"  Aufbau... ({elapsed}s/{timeout}s)")
        time.sleep(1)
    log(f"Timeout nach {timeout}s.", "warning")
    return False


def check_connection(ip: str, port: int, timeout: int = 5,
                     retries: int = 5, delay: float = 2.0) -> bool:
    for i in range(1, retries + 1):
        if _cancel_event.is_set():
            return False
        log(f"Verbindungstest {ip}:{port} ({i}/{retries})...")
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((ip, port))
            s.close()
            log(f"Verbunden mit {ip}:{port}")
            return True
        except socket.timeout:
            log("Timeout", "warning")
        except ConnectionRefusedError:
            log("Abgelehnt", "warning")
        except Exception as e:
            log(f"Fehler: {e}", "warning")
        if i < retries:
            time.sleep(delay)
    log(f"Nicht erreichbar: {ip}:{port}", "error")
    return False


def _wait_service_gone(tn: str, timeout: int = 15) -> bool:
    for _ in range(timeout):
        if not _service_state(tn):
            return True
        time.sleep(1)
    return not _service_state(tn)


# ── Dialog-Auto-Schließer ────────────────────────────────────────────────

_dismiss_running = False
_dismiss_stop = threading.Event()


def _start_dialog_dismisser():
    global _dismiss_running
    if _dismiss_running:
        return
    _dismiss_running = True
    _dismiss_stop.clear()
    threading.Thread(target=_dialog_dismisser_loop, daemon=True).start()


def _dialog_dismisser_loop():
    global _dismiss_running

    user32   = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)

    user32.EnumWindows.argtypes         = [WNDENUMPROC, wt.LPARAM]
    user32.GetWindowTextW.argtypes      = [wt.HWND, ctypes.c_wchar_p, ctypes.c_int]
    user32.GetClassNameW.argtypes       = [wt.HWND, ctypes.c_wchar_p, ctypes.c_int]
    user32.IsWindowVisible.argtypes     = [wt.HWND]
    user32.IsWindowVisible.restype      = wt.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
    user32.GetWindowThreadProcessId.restype  = wt.DWORD
    user32.FindWindowExW.argtypes       = [wt.HWND, wt.HWND, ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.FindWindowExW.restype        = wt.HWND
    user32.SendMessageW.argtypes        = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    user32.PostMessageW.argtypes        = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
    kernel32.OpenProcess.argtypes       = [wt.DWORD, wt.BOOL, wt.DWORD]
    kernel32.OpenProcess.restype        = wt.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wt.HANDLE, wt.DWORD, ctypes.c_wchar_p, ctypes.POINTER(wt.DWORD)]
    kernel32.QueryFullProcessImageNameW.restype  = wt.BOOL
    kernel32.CloseHandle.argtypes       = [wt.HANDLE]

    PROCESS_QUERY_LIMITED = 0x1000
    BM_CLICK    = 0x00F5
    WM_CLOSE    = 0x0010
    WM_COMMAND  = 0x0111
    IDOK        = 1

    BAD_TITLES      = {"Fehler", "Error", "WireGuard", "Tunnel Error"}
    DIALOG_CLASSES  = ("#32770", "TaskManagerWindow")

    # Nur das echte WireGuard aus dem Programmordner darf Dialoge „geschlossen“ bekommen
    wg_dirs = tuple(
        os.path.normcase(os.path.join(d, "WireGuard") + os.sep)
        for d in {os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")}
        if d)

    # Puffer einmalig anlegen (statt pro Fenster und Durchlauf)
    cls_buf   = ctypes.create_unicode_buffer(64)
    title_buf = ctypes.create_unicode_buffer(256)
    path_buf  = ctypes.create_unicode_buffer(1024)
    found: list = []

    def _is_wireguard(hwnd: int) -> bool:
        pid = wt.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return False
        h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED, False, pid.value)
        if not h:
            return False
        try:
            size = wt.DWORD(len(path_buf))
            if not kernel32.QueryFullProcessImageNameW(h, 0, path_buf, ctypes.byref(size)):
                return False
            full = os.path.normcase(path_buf.value)
        finally:
            kernel32.CloseHandle(h)
        if not full.endswith(os.sep + "wireguard.exe"):
            return False
        return full.startswith(wg_dirs) if wg_dirs else True

    def _close_hwnd(hwnd: int):
        btn = user32.FindWindowExW(hwnd, None, "Button", None)
        if btn:
            user32.SendMessageW(btn, BM_CLICK, 0, 0)
        user32.PostMessageW(hwnd, WM_COMMAND, IDOK, 0)
        user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)

    def _cb(hwnd: int, lparam: int) -> bool:
        # Günstige Prüfungen zuerst: Sichtbarkeit → Fensterklasse → erst dann Prozess öffnen.
        # (Vorher wurde für JEDES sichtbare Fenster fünfmal pro Sekunde ein Prozess-Handle geöffnet.)
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            if not user32.GetClassNameW(hwnd, cls_buf, 64):
                return True
            cls = cls_buf.value
            if cls not in DIALOG_CLASSES:
                return True
            if cls == "TaskManagerWindow":
                user32.GetWindowTextW(hwnd, title_buf, 256)
                if title_buf.value not in BAD_TITLES:
                    return True
            if _is_wireguard(hwnd):
                found.append(hwnd)
        except Exception:
            pass
        return True

    enum_cb = WNDENUMPROC(_cb)      # Referenz halten, sonst wird der Callback freigegeben

    try:
        while not _dismiss_stop.is_set():
            try:
                found.clear()
                user32.EnumWindows(enum_cb, 0)
                for hwnd in list(found):
                    user32.GetWindowTextW(hwnd, title_buf, 256)
                    log(f"WireGuard-Dialog geschlossen: '{title_buf.value}'")
                    _close_hwnd(hwnd)
                    time.sleep(0.3)
            except Exception:
                pass
            _dismiss_stop.wait(0.25)
    finally:
        _dismiss_stop.clear()
        _dismiss_running = False


def _stop_dialog_dismisser():
    _dismiss_stop.set()


# ── Cancel-Mechanismus ───────────────────────────────────────────────────

_cancel_event = threading.Event()


def connect_vpn(config_path: Optional[str]) -> Optional[str]:
    global _we_installed_tunnel
    _we_installed_tunnel = False
    _cancel_event.clear()

    if not config_path:
        log("Keine Konfiguration.", "error")
        return None

    tn = extract_tunnel_name(config_path)
    sn = f"WireGuardTunnel${tn}"
    log(f"Tunnel: {tn}")

    if not _is_valid_tunnel_name(tn):
        log(f"Ungültiger Tunnelname '{tn}' (erlaubt: A-Z a-z 0-9 _ = + . -, max. 32 Zeichen).", "error")
        return None
    cfg_ok, cfg_msg = _validate_config_file(config_path)
    if not cfg_ok:
        log(cfg_msg, "error")
        return None

    _start_dialog_dismisser()

    if _service_state(tn) == "RUNNING":
        log(f"'{sn}' laeuft bereits.")
        _we_installed_tunnel = False
        return config_path

    if _cancel_event.is_set():
        log("Verbindung abgebrochen.", "warning")
        return None

    state = _service_state(tn)
    if state:
        log(f"Raeume alten Dienst auf: {sn} (state={state})")
        if state == "RUNNING":
            _run_silent(["sc.exe", "stop", sn],
                        capture_output=True, text=True, timeout=10)
            time.sleep(2)
        _run_silent(["sc.exe", "delete", sn],
                    capture_output=True, text=True, timeout=10)
        _wait_service_gone(tn)

    if _cancel_event.is_set():
        log("Verbindung abgebrochen.", "warning")
        return None

    try:
        log(f"Installiere Tunnel: {config_path}")
        _run_silent(["wireguard", "/installtunnelservice", config_path],
                    check=True, capture_output=True)
        _we_installed_tunnel = True
        if wait_for_tunnel(tn):
            log("Tunnel aktiviert.")
            return config_path
        else:
            log("Tunnel konnte nicht aktiviert werden.", "warning")
            return config_path
    except subprocess.CalledProcessError as e:
        log(f"Aktivierung fehlgeschlagen (rc={e.returncode}).", "error")
    except FileNotFoundError:
        log("WireGuard nicht gefunden.", "error")
    return None


def disconnect_vpn(config_path: str) -> None:
    global _we_installed_tunnel
    if not config_path:
        return
    tn = extract_tunnel_name(config_path)
    sn = f"WireGuardTunnel${tn}"
    if not _is_valid_tunnel_name(tn):
        log(f"Ungültiger Tunnelname '{tn}' – Trennen übersprungen.", "warning")
        return

    _start_dialog_dismisser()

    state = _service_state(tn)
    if not state:
        log(f"Dienst '{sn}' existiert nicht – nichts zu tun.")
        _we_installed_tunnel = False
        return

    if state == "RUNNING":
        log(f"Stoppe Tunnel: {tn}")
        try:
            _run_silent(["sc.exe", "stop", sn],
                        capture_output=True, text=True, timeout=15)
            for _ in range(10):
                time.sleep(1)
                if _service_state(tn) != "RUNNING":
                    break
            log("Tunnel gestoppt.")
        except Exception as e:
            log(f"Stopp Fehler: {e}", "warning")

    if _we_installed_tunnel:
        log(f"Entferne Tunnel-Dienst: {tn}")
        try:
            _run_silent(["sc.exe", "delete", sn],
                        capture_output=True, text=True, timeout=15)
            if _wait_service_gone(tn, timeout=10):
                log("Tunnel-Dienst entfernt.")
            else:
                log("Dienst konnte nicht vollständig entfernt werden.", "warning")
        except Exception as e:
            log(f"Entfernen Fehler: {e}", "warning")

    _we_installed_tunnel = False


# =============================================================================
#  UPSNAP
# =============================================================================

class UpSnapClient:
    def __init__(self, base_url: str, user: str = "", pw: str = ""):
        self.base_url = base_url.rstrip("/")
        if not _is_http_url(self.base_url):
            log("UpSnap: Ungültige Server-URL (nur http/https erlaubt).", "error")
            self.base_url = ""
        else:
            _warn_if_cleartext_public(self.base_url)
        self.token: Optional[str] = None
        self._user = user
        self._pw = pw
        self._last_status: int = 0          # letzter HTTP-Statuscode
        self._auth_path: str = ""
        if user and pw:
            self._auth(user, pw)

    def _req(self, method: str, path: str, data: Optional[dict] = None,
             silent: bool = False) -> Optional[dict]:
        if not self.base_url:
            return None
        url = f"{self.base_url}{path}"
        hdr = {"Content-Type": "application/json"}
        if self.token:
            hdr["Authorization"] = f"Bearer {self.token}"
        body = json.dumps(data).encode("utf-8") if data else None
        r = request.Request(url, data=body, headers=hdr, method=method)
        try:
            # Kein automatisches Redirect-Following: das Bearer-Token bliebe sonst im Header
            with _NO_REDIRECT_OPENER.open(r, timeout=10) as resp:
                self._last_status = resp.status
                raw = resp.read(_MAX_API_BYTES + 1)
                if len(raw) > _MAX_API_BYTES:
                    raise ValueError("Antwort zu groß")
                return json.loads(raw.decode("utf-8"))
        except error.HTTPError as e:
            self._last_status = e.code
            if not silent:
                log(f"UpSnap {e.code}: {e.reason}", "warning")
        except Exception as e:
            self._last_status = 0
            if not silent:
                log(f"UpSnap Fehler: {e}", "warning")
        return None

    def _auth(self, user: str, pw: str) -> bool:
        log("UpSnap: Anmeldung...")
        candidates = []
        if self._auth_path:
            candidates.append((self._auth_path, "bekannter"))
        candidates.extend([
            ("/api/collections/_superusers/auth-with-password", "Superuser"),
            ("/api/admins/auth-with-password", "Admin"),
            ("/api/collections/users/auth-with-password", "User"),
        ])

        seen = set()
        for ep, label in candidates:
            if ep in seen:
                continue
            seen.add(ep)
            r = self._req("POST", ep, {"identity": user, "password": pw}, silent=True)
            if r and "token" in r:
                self.token = r["token"]
                self._auth_path = ep
                log(f"UpSnap: Angemeldet als {label}.")
                return True
        log("UpSnap: Login fehlgeschlagen.", "error")
        return False

    def reauth(self) -> bool:
        """Token erneuern (nach Ablauf / 401)."""
        if not self._user or not self._pw:
            return False
        log("UpSnap: Token erneuern...")
        return self._auth(self._user, self._pw)

    def get_devices(self) -> Optional[List[dict]]:
        """Geräteliste holen.
        Gibt None zurück bei API-Fehler (Netz, Token), [] bei leerer Liste."""
        r = self._req("GET", "/api/collections/devices/records", silent=True)
        if r is None:
            return None          # Fehler – Display NICHT leeren
        return r.get("items", [])

    def wake(self, did: str) -> bool:
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", str(did or "")):
            log("UpSnap: Ungültige Geräte-ID – WoL abgebrochen.", "error")
            return False
        r = self._req("GET", f"/api/upsnap/wake/{quote(str(did), safe='')}")
        if r is not None:
            log("WoL gesendet.")
            return True
        return False


# =============================================================================
#  CLEANUP
# =============================================================================

_active_config: Optional[str] = None


def _cleanup_temp_rdp():
    for folder in (os.environ.get("TEMP", ""), _secure_work_dir_path()):
        if not folder or not os.path.isdir(folder):
            continue
        try:
            for f in os.listdir(folder):
                if f.startswith("_vpn_") and f.endswith(".rdp"):
                    try:
                        os.remove(os.path.join(folder, f))
                    except OSError:
                        pass
        except OSError:
            pass


def _safe_rdp_filename(name: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in " ._-" else "_" for ch in name)
    safe = safe.strip(" .")
    return safe or "remote"


def _cleanup():
    global _active_config
    if _active_config:
        disconnect_vpn(_active_config)
        _active_config = None
    _cleanup_temp_rdp()


def _sig(s, _):
    _cleanup()
    sys.exit(0)


atexit.register(_cleanup)
signal.signal(signal.SIGINT, _sig)
if hasattr(signal, "SIGBREAK"):
    signal.signal(signal.SIGBREAK, _sig)


# =============================================================================
#  AUTO-UPDATE
# =============================================================================

def _parse_version(tag: str) -> tuple:
    tag = tag.lstrip("vV").strip()
    parts = []
    for p in tag.split("."):
        clean_num = re.sub(r'[^0-9].*$', '', p)
        try:
            parts.append(int(clean_num) if clean_num else 0)
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _is_installed_installation() -> bool:
    """Prüft, ob die Anwendung über den Installer installiert wurde (z.B. in Program Files oder unins*.exe vorhanden)."""
    if not getattr(sys, 'frozen', False):
        return False
    try:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        if os.path.exists(exe_dir):
            for fname in os.listdir(exe_dir):
                fl = fname.lower()
                if fl.startswith("unins") and fl.endswith(".exe"):
                    return True
        prog_files = [
            os.environ.get("ProgramFiles"),
            os.environ.get("ProgramFiles(x86)"),
            os.environ.get("ProgramW6432"),
        ]
        for pf in prog_files:
            if pf and os.path.abspath(exe_dir).lower().startswith(os.path.abspath(pf).lower()):
                return True
    except Exception:
        pass
    return False


def _select_update_assets(assets: list) -> Tuple[Optional[dict], Optional[dict]]:
    exe_assets = [
        asset for asset in assets
        if str(asset.get("name", "")).lower().endswith(".exe")
    ]
    if not exe_assets:
        return None, None

    is_installed = _is_installed_installation()
    if is_installed:
        # Bei installierter Version Installer (Setup) bevorzugen
        exe_asset = next(
            (asset for asset in exe_assets
             if str(asset.get("name", "")).lower() == "vpn_connect_setup.exe"),
            next(
                (asset for asset in exe_assets
                 if "setup" in str(asset.get("name", "")).lower()),
                next(
                    (asset for asset in exe_assets
                     if str(asset.get("name", "")).lower() == "vpn_connect.exe"),
                    exe_assets[0]
                )
            )
        )
    else:
        # Bei portabler Version Standalone-EXE bevorzugen
        exe_asset = next(
            (asset for asset in exe_assets
             if str(asset.get("name", "")).lower() == "vpn_connect.exe"),
            next(
                (asset for asset in exe_assets
                 if "setup" not in str(asset.get("name", "")).lower()),
                exe_assets[0]
            )
        )

    exe_name = str(exe_asset.get("name", "")).lower()
    exe_stem = exe_name[:-4] if exe_name.endswith(".exe") else exe_name

    sha_suffixes = (".sha256", ".sha256.txt", ".sha256sum")
    sha_assets = [
        asset for asset in assets
        if str(asset.get("name", "")).lower().endswith(sha_suffixes)
    ]
    expected_names = {
        f"{exe_name}.sha256",
        f"{exe_name}.sha256.txt",
        f"{exe_stem}.sha256",
        f"{exe_stem}.sha256.txt",
        f"{exe_stem}.sha256sum",
    }

    sha_asset = next(
        (asset for asset in sha_assets
         if str(asset.get("name", "")).lower() in expected_names),
        None,
    )
    if not sha_asset:
        sha_asset = next(
            (asset for asset in sha_assets
             if exe_stem and exe_stem in str(asset.get("name", "")).lower()),
            None,
        )
    if not sha_asset and len(sha_assets) == 1:
        sha_asset = sha_assets[0]

    return exe_asset, sha_asset


def check_for_update(raise_on_error: bool = False) -> Optional[dict]:
    api = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
    try:
        req = request.Request(api, headers={"Accept": "application/vnd.github+json",
                                            "User-Agent": "VPN-Connect-Updater"})
        with request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
            data = json.loads(resp.read(_MAX_API_BYTES).decode("utf-8"))

        remote_tag = _clean_tag(data.get("tag_name", ""))
        if not remote_tag:
            return None

        if _parse_version(remote_tag) <= _parse_version(APP_VERSION):
            log(f"Kein Update (lokal={APP_VERSION}, remote={remote_tag}).")
            return None

        assets = [a for a in data.get("assets", []) if isinstance(a, dict)]
        exe_asset, sha_asset = _select_update_assets(assets)

        # Nur Dateien aus dem eigenen Repository (https, GitHub-Hosts) sind zulässig
        if exe_asset and not _is_trusted_update_url(
                str(exe_asset.get("browser_download_url", "")), require_repo_path=True):
            log("Update-Asset hat keine vertrauenswürdige Download-URL – Update abgebrochen.", "error")
            if raise_on_error:
                raise ValueError("Download-URL des Updates ist nicht vertrauenswürdig.")
            return None
        if sha_asset and not _is_trusted_update_url(
                str(sha_asset.get("browser_download_url", "")), require_repo_path=True):
            log("SHA256-Asset hat keine vertrauenswürdige URL – ignoriert.", "warning")
            sha_asset = None

        if exe_asset:
            sha_hex = None
            if sha_asset:
                try:
                    sha_hex = _fetch_sha256(sha_asset["browser_download_url"])
                    log("SHA256 aus Release-Asset geladen.")
                except Exception as e:
                    log(f"SHA256 konnte nicht geladen werden: {e}", "warning")

            if not sha_hex:
                log("Kein SHA256-Hash im Release gefunden – Update abgebrochen.", "error")
                if raise_on_error:
                    raise ValueError("Kein SHA256-Prüfsummen-Asset im Release gefunden.")
                return None

            log(f"Update verfügbar: {remote_tag} (aktuell: {APP_VERSION})")
            return {
                "tag": remote_tag,
                "url": exe_asset["browser_download_url"],
                "size": exe_asset.get("size", 0),
                "name": _safe_asset_name(exe_asset.get("name", "")),
                "sha": sha_hex,
            }
        else:
            log("Release ohne .exe-Asset.", "warning")
            if raise_on_error:
                raise ValueError("Keine passende .exe-Datei im Release vorhanden.")
    except error.HTTPError as e:
        if e.code == 404:
            log("Kein Release auf GitHub vorhanden – Update-Check uebersprungen.")
        else:
            log(f"Update-Check fehlgeschlagen: HTTP {e.code}", "warning")
        if raise_on_error:
            raise
    except Exception as e:
        log(f"Update-Check fehlgeschlagen: {e}", "warning")
        if raise_on_error:
            raise
    return None


def _fetch_sha256(url: str) -> str:
    """Liest ein SHA256-File und gibt den Hex-String zurück."""
    if not _is_trusted_update_url(url):
        raise ValueError("Unzulässige SHA256-URL.")
    req = request.Request(url, headers={"User-Agent": "VPN-Connect-Updater"})
    with request.urlopen(req, timeout=10, context=_SSL_CTX) as resp:
        txt = resp.read(4096).decode("utf-8", errors="ignore")
    first = txt.strip().split()[0]
    if len(first) >= 64 and all(c in "0123456789abcdefABCDEF" for c in first[:64]):
        return first[:64].lower()
    raise ValueError("Kein gültiger SHA256-Hash gefunden.")


def download_update(url: str, dest: str, progress_cb=None,
                    expected_size: int = 0, expected_sha: Optional[str] = None) -> bool:
    part = f"{dest}.{secrets.token_hex(4)}.part"
    try:
        if not _is_trusted_update_url(url, require_repo_path=True):
            log("Update-URL ist nicht vertrauenswürdig – Download abgebrochen.", "error")
            return False
        if not expected_sha:
            log("Kein Hash angegeben – Sicherheitscheck schlägt fehl.", "error")
            return False
        if expected_size and expected_size > _MAX_UPDATE_BYTES:
            log(f"Update unplausibel groß ({expected_size} Bytes) – abgebrochen.", "error")
            return False

        os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
        req = request.Request(url, headers={
            "User-Agent": "VPN-Connect-Updater",
            "Accept": "application/octet-stream"
        })
        with request.urlopen(req, timeout=60, context=_SSL_CTX) as resp:
            # Nach Weiterleitungen (GitHub → CDN) muss das Ziel weiterhin ein GitHub-Host sein
            if not _is_trusted_update_url(resp.geturl()):
                log(f"Weiterleitung auf unzulässigen Host: {urlparse(resp.geturl()).hostname}", "error")
                return False
            total = int(resp.headers.get("Content-Length", 0) or 0)
            if total > _MAX_UPDATE_BYTES:
                log(f"Update unplausibel groß ({total} Bytes) – abgebrochen.", "error")
                return False
            done = 0
            hasher = hashlib.sha256()
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    done += len(chunk)
                    if done > _MAX_UPDATE_BYTES:
                        raise ValueError("Download überschreitet das Größenlimit")
                    f.write(chunk)
                    hasher.update(chunk)
                    if progress_cb:
                        progress_cb(done, total)

        if expected_size and done != expected_size:
            log(f"Download-Größe stimmt nicht ({done} != {expected_size})", "error")
            return False

        file_sha = hasher.hexdigest()
        if file_sha.lower() != expected_sha.lower():
            log(f"SHA256 stimmt nicht überein (erwartet {expected_sha}, erhalten {file_sha})", "error")
            return False

        with open(part, "rb") as f:
            if f.read(2) != b"MZ":
                log("Heruntergeladene Datei ist keine ausführbare Windows-Datei.", "error")
                return False

        os.replace(part, dest)      # erst nach erfolgreicher Prüfung unter dem Zielnamen sichtbar
        log(f"Download abgeschlossen: {dest} (SHA256 {file_sha})")
        return True
    except Exception as e:
        log(f"Download fehlgeschlagen: {e}", "error")
        return False
    finally:
        try:
            if os.path.exists(part):
                os.remove(part)
        except OSError:
            pass


def _installed_exe_path(current_exe: Optional[str] = None) -> str:
    current_exe = current_exe or sys.executable
    return os.path.join(os.path.dirname(os.path.abspath(current_exe)), APP_EXE_NAME)


def apply_update(new_exe: str, exit_app: bool = True) -> bool:
    if not getattr(sys, 'frozen', False):
        log("Update nur als EXE möglich.", "warning")
        return False
    if not os.path.exists(new_exe):
        log(f"Update-Datei fehlt: {new_exe}", "error")
        return False

    # Wenn der neue Dateiname auf einen Installer hindeutet, führen wir diesen silent aus.
    is_installer = "setup" in os.path.basename(new_exe).lower()
    if is_installer:
        log("Installer erkannt – starte geräuschlose Installation...")
        pid = os.getpid()
        temp_dir = _secure_work_dir()
        installer_ps1 = os.path.join(temp_dir, f"_vpn_installer_{secrets.token_hex(4)}.ps1")
        installer_log = log_file
        target_exe = _installed_exe_path()
        script = """$ErrorActionPreference = "Continue"
$logFile = {log_file}
$newExe = {new_exe}
"$(Get-Date -Format o) Installer-Skript gestartet" | Out-File $logFile -Append -Encoding UTF8
$appPid = {pid}
try {{
    "$(Get-Date -Format o) Warte auf PID $appPid ..." | Out-File $logFile -Append -Encoding UTF8
    Wait-Process -Id $appPid -Timeout 30 -ErrorAction SilentlyContinue
}} catch {{ }}
"$(Get-Date -Format o) Starte Installer: $newExe" | Out-File $logFile -Append -Encoding UTF8
try {{
    Start-Process -FilePath $newExe -ArgumentList "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART" -Wait
    "$(Get-Date -Format o) Installer abgeschlossen" | Out-File $logFile -Append -Encoding UTF8
}} catch {{
    "$(Get-Date -Format o) Installer-Fehler: $_" | Out-File $logFile -Append -Encoding UTF8
}}
Remove-Item $newExe -Force -ErrorAction SilentlyContinue
$targetExe = {target_exe}
Start-Sleep -Seconds 2
$running = Get-Process -Name "VPN_Connect" -ErrorAction SilentlyContinue
if (-not $running -and (Test-Path $targetExe)) {{
    "$(Get-Date -Format o) Starte installierte App neu: $targetExe" | Out-File $logFile -Append -Encoding UTF8
    Start-Process $targetExe
}}
Remove-Item $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
""".format(pid=pid, new_exe=_ps_quote(new_exe), log_file=_ps_quote(installer_log),
           target_exe=_ps_quote(target_exe))
        try:
            with open(installer_ps1, "w", encoding="utf-8-sig") as f:   # BOM: Umlaute in Pfaden
                f.write(script)
            log(f"Installer-Skript geschrieben: {installer_ps1}")
            ps_exe = _resolve_executable("powershell.exe")
            subprocess.Popen([ps_exe, "-NoProfile", "-NonInteractive",
                              "-ExecutionPolicy", "Bypass", "-File", installer_ps1],
                             creationflags=CREATE_NO_WINDOW)
            log("Installer-Wrapper gestartet, Anwendung wird beendet...")
            if exit_app:
                sys.exit(0)
            return True
        except Exception as e:
            log(f"Installer-Start fehlgeschlagen: {e}", "error")
            return False

    current = sys.executable
    target = _installed_exe_path(current)
    backup = target + ".old"
    pid = os.getpid()

    # Hilfsskript schreiben, das nach Prozessende ersetzt
    temp_dir = _secure_work_dir()
    updater_ps1 = os.path.join(temp_dir, f"_vpn_updater_{secrets.token_hex(4)}.ps1")
    updater_log = log_file

    script = """$ErrorActionPreference = "Continue"
$logFile = {log_file}
"$(Get-Date -Format o) Updater-Skript gestartet" | Out-File $logFile -Append -Encoding UTF8
$current = {current}
$new = {new}
$target = {target}
$backup = {backup}
$appPid = {pid}

try {{
    "$(Get-Date -Format o) Warte auf PID $appPid ..." | Out-File $logFile -Append -Encoding UTF8
    Wait-Process -Id $appPid -Timeout 30 -ErrorAction SilentlyContinue
}} catch {{ }}
"$(Get-Date -Format o) Prozess beendet, starte Update..." | Out-File $logFile -Append -Encoding UTF8

function Wait-ForUnlock($path, $retries) {{
    for ($i=0; $i -lt $retries; $i++) {{
        try {{
            $fs = [System.IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
            $fs.Close()
            return $true
        }} catch {{
            Start-Sleep -Milliseconds 500
        }}
    }}
    return $false
}}

if (Test-Path $backup) {{ Remove-Item $backup -Force -ErrorAction SilentlyContinue }}

$currentFull = [System.IO.Path]::GetFullPath($current)
$targetFull = [System.IO.Path]::GetFullPath($target)
$samePath = [System.String]::Equals($currentFull, $targetFull, [System.StringComparison]::OrdinalIgnoreCase)
"$(Get-Date -Format o) current=$currentFull target=$targetFull samePath=$samePath" | Out-File $logFile -Append -Encoding UTF8

"$(Get-Date -Format o) Warte auf Unlock: $current" | Out-File $logFile -Append -Encoding UTF8
if (-not (Wait-ForUnlock $current 40)) {{
    "$(Get-Date -Format o) FEHLER: Aktuelle Datei gesperrt" | Out-File $logFile -Append -Encoding UTF8
    exit 1
}}

try {{
    if ($samePath) {{
        "$(Get-Date -Format o) Move current -> backup" | Out-File $logFile -Append -Encoding UTF8
        Move-Item -Force $current $backup
    }} else {{
        if (Test-Path $target) {{
            "$(Get-Date -Format o) Warte auf Unlock: $target" | Out-File $logFile -Append -Encoding UTF8
            if (-not (Wait-ForUnlock $target 40)) {{
                "$(Get-Date -Format o) FEHLER: Zieldatei gesperrt" | Out-File $logFile -Append -Encoding UTF8
                exit 1
            }}
            Move-Item -Force $target $backup
        }}
        if (Test-Path $current) {{
            Remove-Item $current -Force -ErrorAction SilentlyContinue
        }}
    }}

    "$(Get-Date -Format o) Move new -> target" | Out-File $logFile -Append -Encoding UTF8
    Move-Item -Force $new $target
    "$(Get-Date -Format o) Starte neue Version: $target" | Out-File $logFile -Append -Encoding UTF8
    Start-Process $target "--cleanup"
    "$(Get-Date -Format o) Update erfolgreich abgeschlossen" | Out-File $logFile -Append -Encoding UTF8
}} catch {{
    "$(Get-Date -Format o) FEHLER: $_" | Out-File $logFile -Append -Encoding UTF8
    # Rollback versuchen
    if ((Test-Path $backup) -and -not (Test-Path $target)) {{
        "$(Get-Date -Format o) Rollback: backup -> target" | Out-File $logFile -Append -Encoding UTF8
        Move-Item -Force $backup $target
    }}
    exit 1
}}
Remove-Item $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue
""".format(current=_ps_quote(current), new=_ps_quote(new_exe),
           target=_ps_quote(target), backup=_ps_quote(backup),
           pid=pid, log_file=_ps_quote(updater_log))
    try:
        with open(updater_ps1, "w", encoding="utf-8-sig") as f:   # BOM: Umlaute in Pfaden
            f.write(script)
        log(f"Updater-Skript geschrieben: {updater_ps1}")

        ps_exe = _resolve_executable("powershell.exe")

        # Start PowerShell Helper im Hintergrund
        subprocess.Popen([ps_exe, "-NoProfile", "-NonInteractive",
                          "-ExecutionPolicy", "Bypass", "-File", updater_ps1],
                         creationflags=CREATE_NO_WINDOW)
        log("Updater gestartet, Anwendung wird beendet...")
        if exit_app:
            sys.exit(0)
        return True
    except Exception as e:
        log(f"Update-Installation fehlgeschlagen: {e}", "error")
        return False


def _cleanup_old_exe():
    if not getattr(sys, 'frozen', False):
        return
    install_dir = os.path.dirname(os.path.abspath(sys.executable))
    candidates = [
        _installed_exe_path() + ".old",
        sys.executable + ".old",
    ]
    for old in candidates:
        if os.path.exists(old):
            for _ in range(5):
                try:
                    os.remove(old)
                    log(f"Alte Version gelöscht: {os.path.basename(old)}")
                    break
                except PermissionError:
                    time.sleep(1)
            else:
                log(f"Alte Version konnte nicht gelöscht werden: {old}", "warning")

    stale_new = os.path.join(install_dir, "VPN_Connect_new.exe")
    if os.path.abspath(stale_new).lower() != os.path.abspath(sys.executable).lower():
        try:
            if os.path.exists(stale_new):
                os.remove(stale_new)
                log("Veraltete Update-Datei gelöscht: VPN_Connect_new.exe")
        except OSError as e:
            log(f"Veraltete Update-Datei konnte nicht gelöscht werden: {e}", "warning")

    # Temporäre Skripte und abgebrochene Downloads aufräumen
    for folder in {os.environ.get("TEMP", _base_dir), _secure_work_dir_path()}:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for fname in names:
            if (fname.startswith(("_vpn_updater", "_vpn_installer")) and fname.endswith(".ps1")) \
                    or (fname.endswith(".part") and folder == _secure_work_dir_path()):
                try:
                    os.remove(os.path.join(folder, fname))
                except OSError:
                    pass


# =============================================================================
#  FARBSCHEMA  –  Modern Dark Fluent Design
# =============================================================================

C = {
    # Hintergründe (konsistentes Layering ohne Farbbruch)
    "bg":        "#0b0f17",
    "sidebar":   "#101622",
    "card":      "#151c28",
    "surface":   "#1c2536",
    "surface_h": "#243045",
    # Rahmen
    "border":    "#253145",
    "border_l":  "#354663",
    # Text
    "fg":        "#f1f5f9",
    "dim":       "#94a3b8",
    # Akzent (Cyan/Teal – live umschaltbar)
    "accent":    "#22d3ee",
    "accent_h":  "#67e8f9",
    # Semantische Farben
    "green":     "#34d399",
    "red":       "#f87171",
    "yellow":    "#fbbf24",
    "orange":    "#fb923c",
    "cyan":      "#22d3ee",
}


def _hex_rgba(hex_color: str, alpha: float) -> str:
    c = QColor(hex_color)
    if not c.isValid():
        return f"rgba(34, 211, 238, {alpha})"
    return f"rgba({c.red()}, {c.green()}, {c.blue()}, {alpha})"


@functools.lru_cache(maxsize=256)
def _vec_icon(kind: str, color: str = "", size: int = 18) -> QIcon:
    """Gecachte Vektor-Icons (Zeichnen per QPainter ist teuer und wurde sekündlich wiederholt)."""
    return _vec_icon_uncached(kind, color, size)


def _vec_icon_uncached(kind: str, color: str = "", size: int = 18) -> QIcon:
    """Erstellt gestochen scharfe Vektor-Icons per QPainter (kein Emoji-Fallback)."""
    col = QColor(color or C["fg"])
    px = QPixmap(size * 2, size * 2)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(2.0, 2.0)

    pen = QPen(col, 1.7)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    s = size
    cx, cy = s / 2.0, s / 2.0

    if kind == "dashboard":
        m = s * 0.16
        w = (s - 2 * m - 2.5) / 2.0
        p.drawRoundedRect(QRectF(m, m, w, w), 2, 2)
        p.drawRoundedRect(QRectF(m + w + 2.5, m, w, w), 2, 2)
        p.drawRoundedRect(QRectF(m, m + w + 2.5, w, w), 2, 2)
        p.drawRoundedRect(QRectF(m + w + 2.5, m + w + 2.5, w, w), 2, 2)
    elif kind == "shield":
        poly = QPolygonF([
            QPointF(cx, s * 0.12),
            QPointF(s * 0.82, s * 0.26),
            QPointF(s * 0.78, s * 0.62),
            QPointF(cx, s * 0.88),
            QPointF(s * 0.22, s * 0.62),
            QPointF(s * 0.18, s * 0.26),
        ])
        p.drawPolygon(poly)
        p.drawLine(QPointF(s * 0.37, cy + 0.5), QPointF(cx - 0.5, s * 0.62))
        p.drawLine(QPointF(cx - 0.5, s * 0.62), QPointF(s * 0.66, s * 0.40))
    elif kind == "activity":
        p.drawPolyline(QPolygonF([
            QPointF(s * 0.12, cy),
            QPointF(s * 0.30, cy),
            QPointF(s * 0.42, s * 0.22),
            QPointF(s * 0.58, s * 0.78),
            QPointF(s * 0.70, cy),
            QPointF(s * 0.88, cy),
        ]))
    elif kind == "settings":
        p.drawEllipse(QPointF(cx, cy), s * 0.16, s * 0.16)
        p.drawEllipse(QPointF(cx, cy), s * 0.32, s * 0.32)
        for angle_i in range(4):
            import math
            ang = angle_i * math.pi / 2.0
            dx, dy = math.cos(ang), math.sin(ang)
            p.drawLine(QPointF(cx + dx * s * 0.32, cy + dy * s * 0.32),
                       QPointF(cx + dx * s * 0.43, cy + dy * s * 0.43))
    elif kind == "power":
        p.drawArc(QRectF(s * 0.20, s * 0.22, s * 0.60, s * 0.60), 52 * 16, 256 * 16)
        p.drawLine(QPointF(cx, s * 0.14), QPointF(cx, cy))
    elif kind == "refresh":
        p.drawArc(QRectF(s * 0.20, s * 0.20, s * 0.60, s * 0.60), 30 * 16, 285 * 16)
        p.drawLine(QPointF(s * 0.78, s * 0.20), QPointF(s * 0.78, s * 0.38))
        p.drawLine(QPointF(s * 0.78, s * 0.38), QPointF(s * 0.60, s * 0.38))
    elif kind == "server":
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.20, s * 0.68, s * 0.25), 2.5, 2.5)
        p.drawRoundedRect(QRectF(s * 0.16, s * 0.55, s * 0.68, s * 0.25), 2.5, 2.5)
        p.drawPoint(QPointF(s * 0.28, s * 0.325))
        p.drawPoint(QPointF(s * 0.28, s * 0.675))
    elif kind == "monitor":
        p.drawRoundedRect(QRectF(s * 0.14, s * 0.20, s * 0.72, s * 0.46), 2.5, 2.5)
        p.drawLine(QPointF(cx, s * 0.66), QPointF(cx, s * 0.80))
        p.drawLine(QPointF(s * 0.34, s * 0.80), QPointF(s * 0.66, s * 0.80))
    elif kind == "clock":
        p.drawEllipse(QPointF(cx, cy), s * 0.34, s * 0.34)
        p.drawLine(QPointF(cx, cy), QPointF(cx, s * 0.30))
        p.drawLine(QPointF(cx, cy), QPointF(s * 0.66, cy + 1.5))
    elif kind == "palette":
        p.drawEllipse(QPointF(cx, cy), s * 0.34, s * 0.34)
        p.setBrush(QBrush(col))
        p.drawEllipse(QPointF(cx - 2.5, cy - 2), 1.4, 1.4)
        p.drawEllipse(QPointF(cx + 2.5, cy - 2), 1.4, 1.4)
        p.drawEllipse(QPointF(cx, cy + 2.5), 1.4, 1.4)
    elif kind == "download":
        p.drawLine(QPointF(cx, s * 0.16), QPointF(cx, s * 0.64))
        p.drawLine(QPointF(cx, s * 0.64), QPointF(s * 0.32, s * 0.46))
        p.drawLine(QPointF(cx, s * 0.64), QPointF(s * 0.68, s * 0.46))
        p.drawLine(QPointF(s * 0.22, s * 0.80), QPointF(s * 0.78, s * 0.80))
    elif kind == "search":
        p.drawEllipse(QPointF(s * 0.43, s * 0.43), s * 0.24, s * 0.24)
        p.drawLine(QPointF(s * 0.60, s * 0.60), QPointF(s * 0.82, s * 0.82))
    elif kind == "external":
        p.drawRoundedRect(QRectF(s * 0.18, s * 0.28, s * 0.54, s * 0.54), 2, 2)
        p.drawLine(QPointF(s * 0.52, s * 0.48), QPointF(s * 0.82, s * 0.18))
        p.drawLine(QPointF(s * 0.62, s * 0.18), QPointF(s * 0.82, s * 0.18))
        p.drawLine(QPointF(s * 0.82, s * 0.18), QPointF(s * 0.82, s * 0.38))
    elif kind == "trash":
        p.drawLine(QPointF(s * 0.22, s * 0.28), QPointF(s * 0.78, s * 0.28))
        p.drawLine(QPointF(s * 0.38, s * 0.20), QPointF(s * 0.62, s * 0.20))
        p.drawRoundedRect(QRectF(s * 0.28, s * 0.28, s * 0.44, s * 0.54), 2, 2)
    elif kind == "sliders":
        p.drawLine(QPointF(s * 0.16, s * 0.32), QPointF(s * 0.84, s * 0.32))
        p.drawLine(QPointF(s * 0.16, s * 0.68), QPointF(s * 0.84, s * 0.68))
        p.setBrush(QBrush(col))
        p.drawEllipse(QPointF(s * 0.36, s * 0.32), 2.4, 2.4)
        p.drawEllipse(QPointF(s * 0.64, s * 0.68), 2.4, 2.4)

    p.end()
    return QIcon(px)


_APP_ICON_CACHE: Optional[QIcon] = None


def _app_icon_paths() -> List[str]:
    paths = [os.path.join(_base_dir, "assets", "app_icon.ico")]
    bundle_dir = getattr(sys, "_MEIPASS", "")
    if bundle_dir:
        paths.append(os.path.join(bundle_dir, "assets", "app_icon.ico"))
    return paths


def _render_app_icon_pixmap(size: int) -> QPixmap:
    px = QPixmap(size, size)
    px.fill(Qt.GlobalColor.transparent)

    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(size / 256, size / 256)

    bg = QLinearGradient(0, 0, 256, 256)
    bg.setColorAt(0.0, QColor("#102033"))
    bg.setColorAt(0.55, QColor("#123b4a"))
    bg.setColorAt(1.0, QColor("#0f766e"))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(bg))
    p.drawRoundedRect(10, 10, 236, 236, 54, 54)

    p.setBrush(QColor(34, 211, 238, 42))
    p.drawEllipse(142, 24, 88, 88)
    p.setBrush(QColor(52, 211, 153, 36))
    p.drawEllipse(34, 150, 96, 96)

    net_pen = QPen(QColor("#67e8f9"), 12)
    net_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(net_pen)
    p.drawLine(128, 128, 76, 178)
    p.drawLine(128, 128, 180, 178)
    p.drawLine(128, 128, 128, 74)

    node_border = QPen(QColor("#0b1222"), 8)
    p.setPen(node_border)
    p.setBrush(QColor("#e5ecf5"))
    p.drawEllipse(60, 162, 34, 34)
    p.drawEllipse(162, 162, 34, 34)
    p.drawEllipse(111, 57, 34, 34)

    house_pen = QPen(QColor("#e5ecf5"), 14)
    house_pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    house_pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    p.setPen(house_pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawLine(76, 126, 128, 78)
    p.drawLine(128, 78, 180, 126)
    p.drawRoundedRect(88, 116, 80, 62, 12, 12)

    p.setPen(QPen(QColor("#0b1222"), 8))
    p.setBrush(QColor("#34d399"))
    p.drawEllipse(108, 108, 40, 40)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#e5ecf5"))
    p.drawEllipse(121, 121, 14, 14)

    p.end()
    return px


def get_app_icon() -> QIcon:
    global _APP_ICON_CACHE
    if _APP_ICON_CACHE is not None and not _APP_ICON_CACHE.isNull():
        return _APP_ICON_CACHE

    for icon_path in _app_icon_paths():
        if os.path.exists(icon_path):
            icon = QIcon(icon_path)
            if not icon.isNull():
                _APP_ICON_CACHE = icon
                return icon

    icon = QIcon()
    for size in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(_render_app_icon_pixmap(size))
    _APP_ICON_CACHE = icon
    return icon


def _apply_accent_color(hex_code: str) -> None:
    color = QColor(hex_code)
    if not color.isValid():
        return
    C["accent"] = color.name()
    C["accent_h"] = color.lighter(130).name()
    C["cyan"] = color.name()


# =============================================================================
#  GLOBAL STYLESHEET
# =============================================================================

def get_global_qss():
    return f"""
QMainWindow {{
    background-color: {C['bg']};
}}
QWidget {{
    color: {C['fg']};
    font-family: 'Segoe UI Variable Text', 'Segoe UI', sans-serif;
    font-size: 10pt;
    background-color: transparent;
}}
QScrollArea {{
    background-color: transparent;
    border: none;
}}
/* Scrollbar – modern & schmal */
QScrollBar:vertical {{
    background: transparent;
    width: 8px;
    margin: 4px 2px;
    border: none;
}}
QScrollBar::handle:vertical {{
    background: rgba(148, 163, 184, 0.25);
    min-height: 28px;
    border-radius: 4px;
}}
QScrollBar::handle:vertical:hover {{
    background: rgba(148, 163, 184, 0.45);
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    height: 0px;
    background: transparent;
}}
QLabel {{
    background: transparent;
}}
#settingsScroll QLabel {{
    color: {C['fg']};
    font-size: 9.5pt;
}}
/* Eingabefelder */
QLineEdit {{
    background-color: {C['surface']};
    color: {C['fg']};
    border: 1px solid {C['border']};
    border-radius: 7px;
    padding: 7px 12px;
    selection-background-color: {C['accent']};
    selection-color: #000000;
}}
QLineEdit:hover {{
    border: 1px solid {C['border_l']};
    background-color: {C['surface_h']};
}}
QLineEdit:focus {{
    border: 1px solid {C['accent']};
    background-color: {C['surface_h']};
}}
QLineEdit::placeholder {{
    color: {C['dim']};
}}
/* ComboBox */
QComboBox {{
    background-color: {C['surface']};
    color: {C['fg']};
    border: 1px solid {C['border']};
    border-radius: 7px;
    padding: 7px 12px;
    min-width: 7em;
}}
QComboBox:hover {{
    border: 1px solid {C['border_l']};
    background-color: {C['surface_h']};
}}
QComboBox:focus {{
    border: 1px solid {C['accent']};
}}
QComboBox::drop-down {{
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 22px;
    border-left-width: 0px;
}}
QComboBox QAbstractItemView {{
    background-color: {C['card']};
    color: {C['fg']};
    selection-background-color: {_hex_rgba(C['accent'], 0.25)};
    selection-color: {C['fg']};
    border: 1px solid {C['border_l']};
    border-radius: 6px;
    padding: 4px;
}}
/* ToolTip */
QToolTip {{
    background-color: {C['card']};
    color: {C['fg']};
    border: 1px solid {C['border_l']};
    padding: 6px 10px;
    border-radius: 6px;
    font-size: 9pt;
}}
/* Listen */
QListWidget {{
    background-color: {C['bg']};
    color: {C['fg']};
    border: 1px solid {C['border']};
    border-radius: 8px;
    padding: 4px;
    outline: none;
}}
QListWidget::item {{
    padding: 8px 12px;
    margin: 2px 0;
    border-radius: 6px;
    border: 1px solid transparent;
}}
QListWidget::item:selected {{
    background-color: {_hex_rgba(C['accent'], 0.16)};
    color: {C['fg']};
    border: 1px solid {_hex_rgba(C['accent'], 0.45)};
}}
QListWidget::item:hover:!selected {{
    background-color: {C['surface']};
}}
/* Log- & Mehrzeilen-Textfelder */
QTextEdit {{
    background-color: {C['bg']};
    color: {C['dim']};
    border: 1px solid {C['border']};
    border-radius: 8px;
    padding: 10px;
    font-family: 'Cascadia Code', 'Consolas', monospace;
    font-size: 9pt;
    selection-background-color: {C['accent']};
    selection-color: #000000;
}}
QTextEdit:focus {{
    border: 1px solid {C['accent']};
}}
/* ProgressBar */
QProgressBar {{
    background-color: {C['surface']};
    border: 1px solid {C['border']};
    border-radius: 5px;
    height: 8px;
    text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{
    background-color: {C['accent']};
    border-radius: 4px;
}}
/* Schaltflächen (Basis) */
QPushButton {{
    border: 1px solid {C['border']};
    border-radius: 7px;
    padding: 7px 14px;
    min-height: 30px;
    font-size: 9pt;
    font-family: 'Segoe UI Variable Text', 'Segoe UI', sans-serif;
    font-weight: 600;
    background-color: {C['surface']};
    color: {C['fg']};
}}
QPushButton:hover {{
    background-color: {C['surface_h']};
    border: 1px solid {C['border_l']};
}}
QPushButton:disabled {{
    background-color: {C['surface']};
    color: rgba(148, 163, 184, 0.38);
    border: 1px solid {C['border']};
}}
/* Checkboxen */
QCheckBox {{
    color: {C['fg']};
    font-size: 9.5pt;
    spacing: 8px;
}}
QCheckBox::indicator {{
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1px solid {C['border_l']};
    background: {C['surface']};
}}
QCheckBox::indicator:hover {{
    border: 1px solid {C['accent']};
}}
QCheckBox::indicator:checked {{
    background-color: {C['accent']};
    border: 1px solid {C['accent']};
}}
/* Dialoge */
QDialog, QMessageBox {{
    background-color: {C['card']};
}}
QDialogButtonBox QPushButton {{
    min-width: 88px;
}}
/* Menü (Tray) */
QMenu {{
    background-color: {C['card']};
    border: 1px solid {C['border_l']};
    border-radius: 8px;
    padding: 5px;
}}
QMenu::item {{
    padding: 6px 16px;
    border-radius: 5px;
    color: {C['fg']};
}}
QMenu::item:selected {{
    background-color: {_hex_rgba(C['accent'], 0.18)};
}}
QMenu::separator {{
    height: 1px;
    background: {C['border']};
    margin: 4px 8px;
}}
"""


# =============================================================================
#  SIGNALE (thread-safe GUI-Kommunikation)
# =============================================================================

class AppSignals(QObject):
    log_signal = pyqtSignal(str)
    status_signal = pyqtSignal(str, str)           # text, color
    connected_signal = pyqtSignal(bool)             # reachable
    disconnected_signal = pyqtSignal()
    cancel_done_signal = pyqtSignal()
    show_devices_signal = pyqtSignal(list)
    enable_login_signal = pyqtSignal()
    logged_in_signal = pyqtSignal()
    update_available_signal = pyqtSignal(dict)
    update_progress_signal = pyqtSignal(str)
    update_progress_pct_signal = pyqtSignal(int)
    update_failed_signal = pyqtSignal()
    apply_update_signal = pyqtSignal(str)
    update_ready_to_exit_signal = pyqtSignal()
    update_not_found_signal = pyqtSignal(str)
    update_check_failed_signal = pyqtSignal(str)
    update_prompt_signal = pyqtSignal(dict)
    device_status_signal = pyqtSignal(object, str, str)  # label, text, color
    btns_state_signal = pyqtSignal(list, bool)            # btn_refs, enabled
    trigger_rdp_signal = pyqtSignal(str, str, list, object, str, str)  # ip, name, btns, lbl, user, pw
    ask_rdp_signal = pyqtSignal(str, str, list, object, str, str)      # ip, name, btns, lbl, user, pw
    ping_result_signal = pyqtSignal(str)              # "{ms} ms" or "---"
    reconnect_signal = pyqtSignal()                   # trigger auto-reconnect
    auto_login_signal = pyqtSignal()                  # trigger upsnap auto-login
    vpn_ip_signal = pyqtSignal(str)                   # VPN tunnel IP
    history_updated_signal = pyqtSignal()
    transfer_signal = pyqtSignal(str)                  # "↓ X MB  ↑ Y MB"
    alert_signal = pyqtSignal(str, str, str)           # title, msg, level


# =============================================================================
#  CUSTOM WIDGETS
# =============================================================================

class DotWidget(QWidget):
    """Status-Indikator mit optionalem sanftem Puls-Halo."""
    def __init__(self, color: str = C["red"], size: int = 12,
                 pulsing: bool = False, parent=None):
        super().__init__(parent)
        self._color = color
        self._size = size
        self._pulsing = pulsing
        self._phase = 0.0
        pad = 6
        self.setFixedSize(size + pad, size + pad)
        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(55)
        self._pulse_timer.timeout.connect(self._tick_pulse)
        if pulsing and self.isVisible():
            self._pulse_timer.start()

    def showEvent(self, event):
        super().showEvent(event)
        if self._pulsing and not self._pulse_timer.isActive():
            self._pulse_timer.start()

    def hideEvent(self, event):
        self._pulse_timer.stop()          # kein Dauer-Repaint im Tray / bei anderer Seite
        super().hideEvent(event)

    def _tick_pulse(self):
        self._phase = (self._phase + 0.14) % (2.0 * 3.14159265)
        self.update()

    def set_pulsing(self, enabled: bool):
        if self._pulsing == enabled:
            return
        self._pulsing = enabled
        if enabled and self.isVisible():
            self._pulse_timer.start()
        else:
            self._pulse_timer.stop()
        self.update()

    def set_color(self, color: str):
        self._color = color
        self.update()

    def paintEvent(self, event):
        import math
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QColor(self._color)
        cx, cy = self.width() / 2.0, self.height() / 2.0
        r = self._size / 2.0

        if self._pulsing:
            wave = (math.sin(self._phase) + 1.0) / 2.0
            halo_r = r + 1.2 + wave * 2.6
            halo_col = QColor(c)
            halo_col.setAlpha(int(95 * (1.0 - wave * 0.65)))
            p.setBrush(halo_col)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawEllipse(QPointF(cx, cy), halo_r, halo_r)

        p.setBrush(c)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(QPointF(cx, cy), r, r)
        p.end()


class ToggleSwitch(QCheckBox):
    """Moderner Toggle-Switch als QCheckBox-Drop-In (kompatibel mit isChecked/setChecked)."""
    def __init__(self, text: str = "", parent=None):
        super().__init__(text, parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(26)

    def sizeHint(self) -> QSize:
        fm = self.fontMetrics()
        tw = fm.horizontalAdvance(self.text()) if self.text() else 0
        return QSize(42 + (10 + tw if tw else 0), max(26, fm.height() + 8))

    def hitButton(self, pos) -> bool:
        return self.rect().contains(pos)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)

        track_w, track_h = 38.0, 20.0
        y = (self.height() - track_h) / 2.0
        checked = self.isChecked()
        hovered = self.underMouse()

        if not self.isEnabled():
            track_col = QColor(C["surface"])
            thumb_col = QColor(C["dim"])
            border_col = QColor(C["border"])
        elif checked:
            track_col = QColor(C["accent_h"] if hovered else C["accent"])
            thumb_col = QColor("#081018")
            border_col = track_col
        else:
            track_col = QColor(C["surface_h"] if hovered else C["surface"])
            thumb_col = QColor("#e2e8f0" if hovered else C["dim"])
            border_col = QColor(C["border_l"])

        p.setPen(QPen(border_col, 1.0))
        p.setBrush(track_col)
        p.drawRoundedRect(QRectF(1.0, y, track_w, track_h), track_h / 2.0, track_h / 2.0)

        knob_d = 14.0
        knob_x = (1.0 + track_w - knob_d - 3.0) if checked else 4.0
        knob_y = y + (track_h - knob_d) / 2.0
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(thumb_col)
        p.drawEllipse(QRectF(knob_x, knob_y, knob_d, knob_d))

        if self.text():
            p.setPen(QColor(C["fg"] if self.isEnabled() else C["dim"]))
            text_rect = QRectF(track_w + 12.0, 0, self.width() - (track_w + 12.0), self.height())
            p.drawText(text_rect, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self.text())

        p.end()


def _style_btn(btn: QPushButton, bg: str, fg: str, hover: str) -> None:
    is_accent = bg in (C["accent"], C["accent_h"])
    is_danger = bg in (C["red"],)
    if is_accent:
        border_col = C["accent_h"]
        pressed_bg = _hex_rgba(C["accent"], 0.72)
    elif is_danger:
        border_col = "#fca5a5"
        pressed_bg = "rgba(248, 113, 113, 0.72)"
    else:
        border_col = C["border_l"]
        pressed_bg = _hex_rgba(C["fg"], 0.08)
    btn.setStyleSheet(f"""
        QPushButton {{
            background-color: {bg};
            color: {fg};
            border: 1px solid {border_col};
            border-radius: 7px;
            padding: 6px 15px;
            min-height: 20px;
            font-weight: 600;
            font-size: 9pt;
        }}
        QPushButton:hover {{
            background-color: {hover};
            border: 1px solid {hover};
        }}
        QPushButton:pressed {{
            background-color: {pressed_bg};
        }}
        QPushButton:disabled {{
            background-color: {C['surface']};
            color: rgba(148, 163, 184, 0.36);
            border: 1px solid {C['border']};
        }}
    """)


def _make_btn(text: str, bg: str, fg: str, hover: str,
              parent=None, icon_kind: str = "") -> QPushButton:
    """Erstellt einen modern gestylten Button mit optionalem Vektor-Icon."""
    btn = QPushButton(text, parent)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_kind:
        btn.setIcon(_vec_icon(icon_kind, fg, 15))
        btn.setIconSize(QSize(15, 15))
    btn._btn_role = "accent" if bg in (C["accent"], C["accent_h"]) else ("danger" if bg == C["red"] else "custom")
    _style_btn(btn, bg, fg, hover)
    return btn


# =============================================================================
#  GUI
# =============================================================================

def _apply_dark_titlebar(window):
    if sys.platform != "win32":
        return
    try:
        DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        set_window_attribute = ctypes.windll.dwmapi.DwmSetWindowAttribute
        hwnd = int(window.winId())
        rendering_policy = ctypes.c_int(1)
        set_window_attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(rendering_policy), ctypes.sizeof(rendering_policy))
        DWMWA_USE_IMMERSIVE_DARK_MODE_V2 = 19
        set_window_attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_V2, ctypes.byref(rendering_policy), ctypes.sizeof(rendering_policy))
    except Exception as e:
        log(f"Dark Titlebar error: {e}")

class VPNApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowIcon(get_app_icon())
        self.setWindowTitle(f"VPN Connect  v{APP_VERSION}")
        self.setMinimumSize(940, 620)
        self.resize(1080, 720)
        self.setToolTip(
            "Tastaturkürzel:\n"
            "  Strg+K   Verbinden\n"
            "  Strg+D   Trennen\n"
            "  Strg+L   Aktivität & Logs\n"
            "  Strg+H   Verbindungshistorie"
        )
        
        _apply_dark_titlebar(self)

        self.configs: List[Tuple[str, str]] = []
        self.active_config: Optional[str] = None
        self.vpn_connected = False
        self.upsnap: Optional[UpSnapClient] = None
        self._device_widgets: List[QWidget] = []
        self._update_info: Optional[dict] = None
        self._session_start_time: float = 0
        self._favorites: List[str] = []        # device IDs
        self._last_devices: List[dict] = []    # Cache für sofortiges UI Rebuild/Resort
        self._device_filter_mode: str = "all"  # "all" | "online" | "fav"
        self._log_entries: List[str] = []      # Roh-Log-Einträge für Live-Filterung
        self._log_filter_errors_only: bool = False
        self._status_color: str = C["red"]
        self._status_text: str = "Getrennt"
        self.accent_color_pref = C["accent"]   # Initialer Akzentfarben-Wert
        self._rdp_users: dict = {}             # device_name -> username
        self._rdp_passwords: dict = {}         # device_name -> password (base64)
        self._session_config_name: str = ""
        self._last_target_ip: str = TARGET_IP
        self._last_target_port: int = TARGET_PORT
        self._local_ping_tasks: set = set()
        self._split_excludes: List[str] = []    # CIDR/IP/Domain
        self._schedule_enable: bool = False
        self._schedule_connect: str = ""
        self._schedule_disconnect: str = ""
        self._last_schedule_day: str = ""
        self._did_sched_connect: bool = False
        self._did_sched_disconnect: bool = False
        self._bw_threshold_mb: int = 0
        self._bw_alerted: bool = False
        self._http_check_url: str = ""
        self._routes_added: List[str] = []
        self._session_rx: int = 0
        self._session_tx: int = 0
        self._devices_hash: str = ""           # Hash der Geräteliste (Smart-Refresh)
        self._active_ops: set = set()          # Device-IDs mit laufenden Operationen
        self._refresh_in_progress: bool = False  # verhindert parallele API-Aufrufe
        self._remember_upsnap_credentials: bool = True
        self._home_module_order: List[str] = ["status", "vpn", "upsnap"]
        self._home_module_visibility: dict = {
            "status": True,
            "vpn": True,
            "upsnap": True,
        }
        self._home_modules: dict = {}
        self._home_module_titles: dict = {}

        # Debounce-Timer für Settings (verhindert zu häufiges Schreiben bei schnellen Änderungen)
        self._save_timer = QTimer(self)
        self._save_timer.setSingleShot(True)
        self._save_timer.setInterval(300)
        self._save_timer.timeout.connect(self._save_settings)

        # Connection duration
        self._connect_time: float = 0
        self._duration_timer = QTimer(self)
        self._duration_timer.setInterval(1000)
        self._duration_timer.timeout.connect(self._update_duration)

        # Ping
        self._ping_timer = QTimer(self)
        self._ping_timer.setInterval(5000)
        self._ping_timer.timeout.connect(self._ping_tick)
        self._schedule_timer = QTimer(self)
        self._schedule_timer.setInterval(30_000)
        self._schedule_timer.timeout.connect(self._schedule_tick)

        # Auto-Reconnect
        self._reconnect_retries = 0
        self._watchdog_timer = QTimer(self)
        self._watchdog_timer.setInterval(10_000)
        self._watchdog_timer.timeout.connect(self._watchdog_tick)

        # Externer-Tunnel-Erkennung (polling alle 5 Sekunden)
        self._external_tunnel_timer = QTimer(self)
        self._external_tunnel_timer.setInterval(5_000)
        self._external_tunnel_timer.timeout.connect(self._detect_external_tunnel)

        # Signale
        self.sig = AppSignals()

        # Auto-Refresh Timer (alle 3 Sekunden)
        self._auto_refresh_timer = QTimer(self)
        self._auto_refresh_timer.setInterval(3_000)
        self._auto_refresh_timer.timeout.connect(self._auto_refresh_tick)

        # Transfer-Stats Timer
        self._transfer_timer = QTimer(self)
        self._transfer_timer.setInterval(5_000)
        self._transfer_timer.timeout.connect(self._transfer_tick)

        self._loading = True          # blockiert _save_settings während gesamter Initialisierung
        self._build_ui()
        self._connect_signals()
        self._setup_tray()
        self._load_configs()
        self._load_credentials()      # setzt _loading=False am Ende selbst
        self._schedule_timer.start()

        # Update-Check im Hintergrund
        threading.Thread(target=self._check_update_bg, daemon=True).start()

        # Dialog-Dismisser
        _start_dialog_dismisser()

    # ── Signale verbinden ──────────────────────────────────────────────────

    def _connect_signals(self):
        self.sig.log_signal.connect(self._append_log)
        self.sig.status_signal.connect(self._set_status)
        self.sig.connected_signal.connect(self._connected)
        self.sig.disconnected_signal.connect(self._disconnected)
        self.sig.cancel_done_signal.connect(lambda: self.btn_cancel.hide())
        self.sig.show_devices_signal.connect(self._show_devices)
        self.sig.enable_login_signal.connect(
            lambda: (self.btn_login.setEnabled(True), self._mark_upsnap_logged_out()))
        self.sig.logged_in_signal.connect(self._on_logged_in)
        self.sig.update_available_signal.connect(self._show_update_btn)
        self.sig.update_progress_signal.connect(lambda txt: self.btn_update.setText(txt))
        self.sig.update_progress_pct_signal.connect(self._on_update_progress_pct)
        self.sig.update_failed_signal.connect(self._on_update_failed)
        self.sig.apply_update_signal.connect(self._apply_update)
        self.sig.update_ready_to_exit_signal.connect(self._exit_for_update)
        self.sig.update_not_found_signal.connect(self._on_update_not_found)
        self.sig.update_check_failed_signal.connect(self._on_update_check_failed)
        self.sig.update_prompt_signal.connect(self._on_update_prompt)
        self.sig.device_status_signal.connect(self._set_device_status)
        self.sig.btns_state_signal.connect(self._set_btns)
        self.sig.trigger_rdp_signal.connect(
            lambda ip, name, bl, sl, u, pw: self._on_rdp(ip, name, bl, sl, username=u, password=pw))
        self.sig.ask_rdp_signal.connect(self._ask_rdp_anyway)
        self.sig.ping_result_signal.connect(self._update_ping_label)
        self.sig.reconnect_signal.connect(self._on_auto_reconnect)
        self.sig.auto_login_signal.connect(self._try_auto_login)
        self.sig.vpn_ip_signal.connect(self._update_ip_label)
        self.sig.history_updated_signal.connect(self._refresh_history_ui)
        self.sig.transfer_signal.connect(self._update_transfer_label)
        self.sig.alert_signal.connect(self._on_alert)

    # ── Layout ─────────────────────────────────────────────────────────────

    def _card_qss(self, radius: int = 12, bg: str = "", border: str = "") -> str:
        return f"""
            QFrame {{
                background-color: {bg or C['card']};
                border: 1px solid {border or C['border']};
                border-radius: {radius}px;
            }}
        """

    @staticmethod
    def _add_shadow(widget: QWidget, blur: int = 18, alpha: int = 90, offset_y: int = 4):
        eff = QGraphicsDropShadowEffect(widget)
        eff.setBlurRadius(blur)
        eff.setColor(QColor(0, 0, 0, alpha))
        eff.setOffset(0, offset_y)
        widget.setGraphicsEffect(eff)

    def _build_ui(self):
        root = QWidget()
        root.setObjectName("rootShell")
        root.setStyleSheet(f"QWidget#rootShell {{ background-color: {C['bg']}; }}")
        self.setCentralWidget(root)

        shell_layout = QHBoxLayout(root)
        shell_layout.setContentsMargins(0, 0, 0, 0)
        shell_layout.setSpacing(0)

        # ═══════════════════════════════════════════════════════════════════
        #  SIDEBAR (Navigation & Schnellsteuerung)
        # ═══════════════════════════════════════════════════════════════════
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(226)
        self.sidebar.setStyleSheet(f"""
            QFrame#sidebar {{
                background-color: {C['sidebar']};
                border-right: 1px solid {C['border']};
            }}
        """)
        sb_vbox = QVBoxLayout(self.sidebar)
        sb_vbox.setContentsMargins(14, 18, 14, 16)
        sb_vbox.setSpacing(6)

        # Brand Header
        brand_row = QHBoxLayout()
        brand_row.setSpacing(10)
        logo_lbl = QLabel()
        logo_lbl.setPixmap(get_app_icon().pixmap(34, 34))
        logo_lbl.setFixedSize(34, 34)
        brand_row.addWidget(logo_lbl)

        brand_txt = QVBoxLayout()
        brand_txt.setSpacing(1)
        brand_title = QLabel("VPN Connect")
        brand_title.setFont(QFont("Segoe UI Variable Display", 12, QFont.Weight.Bold))
        brand_title.setStyleSheet(f"color: {C['fg']};")
        brand_ver = QLabel(f"v{APP_VERSION} · WireGuard & WoL")
        brand_ver.setStyleSheet(f"color: {C['dim']}; font-size: 8pt;")
        brand_txt.addWidget(brand_title)
        brand_txt.addWidget(brand_ver)
        brand_row.addLayout(brand_txt)
        brand_row.addStretch()
        sb_vbox.addLayout(brand_row)

        sb_vbox.addSpacing(14)

        nav_lbl = QLabel("NAVIGATION")
        nav_lbl.setStyleSheet(
            f"color: {C['dim']}; font-size: 7.5pt; font-weight: 700; "
            f"letter-spacing: 0.9px; padding-left: 8px; margin-bottom: 2px;"
        )
        sb_vbox.addWidget(nav_lbl)

        self.nav_buttons: List[Tuple[QPushButton, str, str]] = []
        nav_specs = [
            ("Übersicht", "dashboard"),
            ("Aktivität & Logs", "activity"),
            ("Einstellungen", "settings"),
        ]
        for idx, (label, icon_kind) in enumerate(nav_specs):
            btn = QPushButton("  " + label.replace("&", "&&"))
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIconSize(QSize(17, 17))
            btn.clicked.connect(lambda checked, i=idx: self._switch_page(i))
            self.nav_buttons.append((btn, label, icon_kind))
            sb_vbox.addWidget(btn)

        sb_vbox.addStretch()

        # Optionaler Update-Hinweis in der Sidebar
        self.sidebar_update_btn = QPushButton("Update verfügbar")
        self.sidebar_update_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.sidebar_update_btn.setIcon(_vec_icon("download", "#061014", 15))
        self.sidebar_update_btn.setIconSize(QSize(15, 15))
        self.sidebar_update_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {C['green']};
                color: #061014;
                border: none;
                border-radius: 8px;
                padding: 8px 10px;
                font-size: 8.5pt;
                font-weight: 700;
                text-align: left;
            }}
            QPushButton:hover {{ background-color: #6ee7b7; }}
        """)
        self.sidebar_update_btn.clicked.connect(self._jump_to_updates)
        self.sidebar_update_btn.hide()
        sb_vbox.addWidget(self.sidebar_update_btn)

        # Sidebar Quick-Status Karte
        self.sidebar_status_card = QFrame()
        self.sidebar_status_card.setObjectName("sidebarStatusCard")
        self.sidebar_status_card.setStyleSheet(f"""
            QFrame#sidebarStatusCard {{
                background-color: {C['card']};
                border: 1px solid {C['border']};
                border-radius: 10px;
            }}
        """)
        sc_layout = QVBoxLayout(self.sidebar_status_card)
        sc_layout.setContentsMargins(12, 12, 12, 12)
        sc_layout.setSpacing(6)

        sc_top = QHBoxLayout()
        sc_top.setSpacing(6)
        self.sidebar_dot = DotWidget(C["red"], size=9)
        sc_top.addWidget(self.sidebar_dot)
        self.sidebar_status_lbl = QLabel("Getrennt")
        self.sidebar_status_lbl.setStyleSheet(f"color: {C['red']}; font-weight: 700; font-size: 9.5pt;")
        sc_top.addWidget(self.sidebar_status_lbl)
        sc_top.addStretch()
        self.sidebar_duration_lbl = QLabel("")
        self.sidebar_duration_lbl.setFont(QFont("Cascadia Code", 8))
        self.sidebar_duration_lbl.setStyleSheet(f"color: {C['dim']};")
        sc_top.addWidget(self.sidebar_duration_lbl)
        sc_layout.addLayout(sc_top)

        self.sidebar_tunnel_lbl = QLabel("Kein Tunnel aktiv")
        self.sidebar_tunnel_lbl.setStyleSheet(f"color: {C['dim']}; font-size: 8.5pt;")
        self.sidebar_tunnel_lbl.setWordWrap(True)
        sc_layout.addWidget(self.sidebar_tunnel_lbl)

        self.sidebar_quick_btn = _make_btn("Verbinden", C["accent"], "#061014", C["accent_h"], icon_kind="power")
        self.sidebar_quick_btn.clicked.connect(self._tray_toggle_vpn)
        sc_layout.addWidget(self.sidebar_quick_btn)

        sb_vbox.addWidget(self.sidebar_status_card)
        shell_layout.addWidget(self.sidebar)

        # ═══════════════════════════════════════════════════════════════════
        #  HAUPTBEREICH (Stacked Pages)
        # ═══════════════════════════════════════════════════════════════════
        self.nav_stack = QStackedWidget()
        self.nav_stack.setObjectName("navStack")
        self.nav_stack.setStyleSheet(f"QWidget#navStack {{ background-color: {C['bg']}; }}")
        shell_layout.addWidget(self.nav_stack, 1)

        # ───────────────────────────────────────────────────────────────────
        #  SEITE 0: DASHBOARD (Übersicht)
        # ───────────────────────────────────────────────────────────────────
        dash_scroll = QScrollArea()
        dash_scroll.setWidgetResizable(True)
        dash_scroll.setFrameShape(QFrame.Shape.NoFrame)
        dash_page = QWidget()
        dash_page.setObjectName("dashPage")
        dash_page.setStyleSheet(f"QWidget#dashPage {{ background-color: {C['bg']}; }}")
        dash_scroll.setWidget(dash_page)

        dash_layout = QVBoxLayout(dash_page)
        dash_layout.setContentsMargins(22, 18, 22, 22)
        dash_layout.setSpacing(14)

        dash_hdr = QHBoxLayout()
        dash_title_box = QVBoxLayout()
        dash_title_box.setSpacing(2)
        dash_title = QLabel("Übersicht")
        dash_title.setFont(QFont("Segoe UI Variable Display", 17, QFont.Weight.DemiBold))
        dash_title.setStyleSheet(f"color: {C['fg']};")
        dash_sub = QLabel("WireGuard-Tunnel steuern, Server überwachen und Geräte wecken")
        dash_sub.setStyleSheet(f"color: {C['dim']}; font-size: 9pt;")
        dash_title_box.addWidget(dash_title)
        dash_title_box.addWidget(dash_sub)
        dash_hdr.addLayout(dash_title_box)
        dash_hdr.addStretch()

        self.btn_dash_customize = _make_btn("Ansicht anpassen", C["surface"], C["fg"], C["surface_h"], icon_kind="sliders")
        self.btn_dash_customize.setToolTip("Dashboard-Module ein-/ausblenden und neu anordnen")
        self.btn_dash_customize.clicked.connect(self._show_home_customize_dialog)
        dash_hdr.addWidget(self.btn_dash_customize)
        dash_layout.addLayout(dash_hdr)

        self.home_modules_container = QWidget()
        self.home_modules_container.setObjectName("homeModulesContainer")
        self.home_modules_container.setStyleSheet(
            "QWidget#homeModulesContainer { background: transparent; border: none; }")
        self.home_modules_layout = QVBoxLayout(self.home_modules_container)
        self.home_modules_layout.setContentsMargins(0, 0, 0, 0)
        self.home_modules_layout.setSpacing(14)
        dash_layout.addWidget(self.home_modules_container)

        # ── Modul 1: Hero Verbindungs-Card ──
        hero_card = QFrame()
        hero_card.setObjectName("heroCard")
        hero_card.setStyleSheet(f"""
            QFrame#heroCard {{
                background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                    stop:0 {C['card']}, stop:1 {C['surface']});
                border: 1px solid {C['border']};
                border-radius: 12px;
            }}
        """)
        self._add_shadow(hero_card, blur=20, alpha=100, offset_y=5)
        self.hero_card = hero_card
        hero_vbox = QVBoxLayout(hero_card)
        hero_vbox.setContentsMargins(18, 16, 18, 14)
        hero_vbox.setSpacing(12)

        hero_top = QHBoxLayout()
        hero_top.setSpacing(12)

        self.status_dot = DotWidget(C["red"], size=13)
        hero_top.addWidget(self.status_dot)

        hero_status_txt = QVBoxLayout()
        hero_status_txt.setSpacing(2)
        self.status_label = QLabel("Getrennt")
        self.status_label.setFont(QFont("Segoe UI Variable Display", 13, QFont.Weight.Bold))
        self.status_label.setStyleSheet(f"color: {C['red']};")
        self.hero_sub_label = QLabel("Bereit — Wähle ein WireGuard-Profil zum Verbinden")
        self.hero_sub_label.setStyleSheet(f"color: {C['dim']}; font-size: 9pt;")
        hero_status_txt.addWidget(self.status_label)
        hero_status_txt.addWidget(self.hero_sub_label)
        hero_top.addLayout(hero_status_txt, 1)

        hero_actions = QHBoxLayout()
        hero_actions.setSpacing(8)
        self.btn_connect = _make_btn("Verbinden", C["accent"], "#061014", C["accent_h"], icon_kind="power")
        self.btn_connect.clicked.connect(self._on_connect)
        hero_actions.addWidget(self.btn_connect)

        self.btn_disconnect = _make_btn("Trennen", C["red"], "#ffffff", "#fca5a5")
        self.btn_disconnect.clicked.connect(self._on_disconnect)
        self.btn_disconnect.setEnabled(False)
        hero_actions.addWidget(self.btn_disconnect)

        self.btn_cancel = _make_btn("Abbrechen", C["surface"], C["fg"], C["surface_h"])
        self.btn_cancel.clicked.connect(self._on_cancel)
        self.btn_cancel.hide()
        hero_actions.addWidget(self.btn_cancel)

        self.btn_browser = _make_btn("Web-UI", C["surface"], C["fg"], C["surface_h"], icon_kind="external")
        self.btn_browser.setToolTip("UpSnap Web-Oberfläche im Browser öffnen")
        self.btn_browser.clicked.connect(self._on_open_browser)
        self.btn_browser.setEnabled(False)
        hero_actions.addWidget(self.btn_browser)

        hero_top.addLayout(hero_actions)
        hero_vbox.addLayout(hero_top)

        # Telemetrie-Chips
        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(10)

        def _make_metric_chip(title_txt: str, init_val: str) -> Tuple[QFrame, QLabel]:
            chip = QFrame()
            chip.setObjectName("metricChip")
            chip.setStyleSheet(f"""
                QFrame#metricChip {{
                    background-color: {C['bg']};
                    border: 1px solid {C['border']};
                    border-radius: 8px;
                }}
            """)
            cl = QVBoxLayout(chip)
            cl.setContentsMargins(12, 8, 12, 8)
            cl.setSpacing(2)
            t = QLabel(title_txt)
            t.setStyleSheet(f"color: {C['dim']}; font-size: 7.5pt; font-weight: 700; letter-spacing: 0.6px; text-transform: uppercase;")
            v = QLabel(init_val)
            v.setFont(make_font("Cascadia Code", 9.5, QFont.Weight.DemiBold))
            v.setStyleSheet(f"color: {C['dim']};")
            cl.addWidget(t)
            cl.addWidget(v)
            return chip, v

        chip_dur, self.duration_label = _make_metric_chip("Laufzeit", "--:--:--")
        chip_ping, self.ping_label = _make_metric_chip("Latenz", "-- ms")
        chip_ip, self.vpn_ip_label = _make_metric_chip("Tunnel-IP (Klick = Kopieren)", "—")
        chip_ip.setCursor(Qt.CursorShape.PointingHandCursor)
        chip_ip.mousePressEvent = lambda ev: self._copy_vpn_ip()
        chip_tx, self.transfer_label = _make_metric_chip("Datentransfer", "↓ 0 B  ↑ 0 B")

        for ch in (chip_dur, chip_ping, chip_ip, chip_tx):
            metrics_row.addWidget(ch, 1)
        hero_vbox.addLayout(metrics_row)

        self.status_module = hero_card

        # ── Modul 2: WireGuard Tunnel ──
        wg_card = QFrame()
        wg_card.setObjectName("wgCard")
        wg_card.setStyleSheet(f"""
            QFrame#wgCard {{
                background-color: {C['card']};
                border: 1px solid {C['border']};
                border-radius: 12px;
            }}
        """)
        self._add_shadow(wg_card, blur=18, alpha=85, offset_y=4)
        wg_layout = QVBoxLayout(wg_card)
        wg_layout.setContentsMargins(16, 14, 16, 14)
        wg_layout.setSpacing(10)

        wg_hdr = QHBoxLayout()
        wg_hdr.setSpacing(8)
        wg_icon = QLabel()
        wg_icon.setPixmap(_vec_icon("shield", C["accent"], 18).pixmap(18, 18))
        wg_hdr.addWidget(wg_icon)
        wg_title = QLabel("WireGuard Profile")
        wg_title.setFont(QFont("Segoe UI Variable Text", 11, QFont.Weight.DemiBold))
        wg_title.setStyleSheet(f"color: {C['fg']};")
        wg_hdr.addWidget(wg_title)

        self.vpn_count_badge = QLabel("0 Profile")
        self.vpn_count_badge.setStyleSheet(
            f"background-color: {C['surface']}; color: {C['dim']}; "
            f"border: 1px solid {C['border']}; border-radius: 10px; "
            f"padding: 2px 8px; font-size: 8pt; font-weight: 600;"
        )
        wg_hdr.addWidget(self.vpn_count_badge)
        wg_hdr.addStretch()

        self.entry_wg_search = QLineEdit()
        self.entry_wg_search.setPlaceholderText("Profil filtern...")
        self.entry_wg_search.setFixedWidth(175)
        self.entry_wg_search.setClearButtonEnabled(True)
        self.entry_wg_search.textChanged.connect(self._filter_configs)
        wg_hdr.addWidget(self.entry_wg_search)

        btn_reload_cfg = _make_btn("Neu einlesen", C["surface"], C["fg"], C["surface_h"], icon_kind="refresh")
        btn_reload_cfg.setToolTip("WireGuard-Konfigurationen neu scannen")
        btn_reload_cfg.clicked.connect(self._load_configs)
        wg_hdr.addWidget(btn_reload_cfg)

        wg_layout.addLayout(wg_hdr)

        self.config_listbox = QListWidget()
        self.config_listbox.setMinimumHeight(110)
        self.config_listbox.setMaximumHeight(185)
        self.config_listbox.itemDoubleClicked.connect(
            lambda: self._on_connect() if not self.vpn_connected else None)
        self.config_listbox.currentRowChanged.connect(lambda: self._schedule_save())
        wg_layout.addWidget(self.config_listbox)

        self.vpn_module = wg_card

        # ── Modul 3: UpSnap / Wake on LAN ──
        snap_card = QFrame()
        snap_card.setObjectName("snapCard")
        snap_card.setStyleSheet(f"""
            QFrame#snapCard {{
                background-color: {C['card']};
                border: 1px solid {C['border']};
                border-radius: 12px;
            }}
        """)
        self._add_shadow(snap_card, blur=18, alpha=85, offset_y=4)
        snap_layout = QVBoxLayout(snap_card)
        snap_layout.setContentsMargins(16, 14, 16, 14)
        snap_layout.setSpacing(10)

        # Versteckte Legacy-Inputs (Login läuft über Popup)
        self.entry_user = QLineEdit(self)
        self.entry_user.hide()
        self.entry_pass = QLineEdit(self)
        self.entry_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.entry_pass.hide()

        snap_hdr = QHBoxLayout()
        snap_hdr.setSpacing(8)
        snap_icon = QLabel()
        snap_icon.setPixmap(_vec_icon("server", C["accent"], 18).pixmap(18, 18))
        snap_hdr.addWidget(snap_icon)
        snap_title = QLabel("UpSnap · Netzwerkgeräte")
        snap_title.setFont(QFont("Segoe UI Variable Text", 11, QFont.Weight.DemiBold))
        snap_title.setStyleSheet(f"color: {C['fg']};")
        snap_hdr.addWidget(snap_title)

        self.upsnap_target_chip = QPushButton("Kein Server")
        self.upsnap_target_chip.setCursor(Qt.CursorShape.PointingHandCursor)
        self.upsnap_target_chip.setToolTip("Klicken, um Server-IP/Port in den Einstellungen zu bearbeiten")
        self.upsnap_target_chip.setStyleSheet(f"""
            QPushButton {{
                background-color: {C['surface']};
                color: {C['dim']};
                border: 1px solid {C['border']};
                border-radius: 10px;
                padding: 2px 10px;
                min-height: 18px;
                font-size: 8pt;
                font-weight: 600;
            }}
            QPushButton:hover {{ border: 1px solid {C['accent']}; color: {C['fg']}; }}
        """)
        self.upsnap_target_chip.clicked.connect(lambda: self._switch_page(2, settings_tab=0))
        snap_hdr.addWidget(self.upsnap_target_chip)

        snap_hdr.addStretch()

        self.upsnap_auth_label = QLabel("Nicht angemeldet")
        self.upsnap_auth_label.setStyleSheet(
            f"background-color: {C['surface']}; color: {C['dim']}; "
            f"border: 1px solid {C['border']}; border-radius: 10px; "
            f"padding: 3px 10px; font-size: 8pt; font-weight: 600;"
        )
        snap_hdr.addWidget(self.upsnap_auth_label)

        self.btn_refresh_devices = _make_btn("", C["surface"], C["fg"], C["surface_h"], icon_kind="refresh")
        self.btn_refresh_devices.setToolTip("Geräteliste manuell aktualisieren")
        self.btn_refresh_devices.setFixedWidth(34)
        self.btn_refresh_devices.clicked.connect(self._manual_refresh_devices)
        self.btn_refresh_devices.hide()
        snap_hdr.addWidget(self.btn_refresh_devices)

        self.btn_login = _make_btn("Anmelden", C["accent"], "#061014", C["accent_h"])
        self.btn_login.setToolTip("UpSnap Login öffnen / Abmelden")
        self.btn_login.clicked.connect(lambda checked=False: self._on_upsnap_login(show_dialog=True))
        snap_hdr.addWidget(self.btn_login)
        snap_layout.addLayout(snap_hdr)

        # Filter-Zeile für Geräte
        self.upsnap_filter_bar = QWidget()
        fb_layout = QHBoxLayout(self.upsnap_filter_bar)
        fb_layout.setContentsMargins(0, 0, 0, 0)
        fb_layout.setSpacing(8)

        self.entry_device_search = QLineEdit()
        self.entry_device_search.setPlaceholderText("Gerät oder IP suchen...")
        self.entry_device_search.setClearButtonEnabled(True)
        self.entry_device_search.setMaximumWidth(230)
        self.entry_device_search.textChanged.connect(self._apply_device_filter)
        fb_layout.addWidget(self.entry_device_search)

        self._dev_filter_btns: List[Tuple[QPushButton, str]] = []
        for lbl_txt, mode in [("Alle", "all"), ("Online", "online"), ("Favoriten", "fav")]:
            fbtn = QPushButton(lbl_txt)
            fbtn.setCheckable(True)
            fbtn.setChecked(mode == "all")
            fbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            fbtn.clicked.connect(lambda checked, m=mode: self._set_device_filter(m))
            self._dev_filter_btns.append((fbtn, mode))
            fb_layout.addWidget(fbtn)
        self._style_device_filter_pills()

        fb_layout.addStretch()
        self.device_info_label = QLabel("")
        self.device_info_label.setStyleSheet(f"color: {C['dim']}; font-size: 8.5pt;")
        self.device_info_label.hide()
        fb_layout.addWidget(self.device_info_label)

        self.upsnap_filter_bar.hide()
        snap_layout.addWidget(self.upsnap_filter_bar)

        snap_layout.addWidget(self._hline())

        # Device-Bereich
        self.device_frame = QVBoxLayout()
        self.device_frame.setSpacing(6)
        self.upsnap_hint = QLabel("Melde dich bei UpSnap an, um Geräte per Wake-on-LAN zu wecken oder via RDP zu steuern.")
        self.upsnap_hint.setStyleSheet(f"color: {C['dim']}; font-size: 9pt; padding: 14px 8px;")
        self.upsnap_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.upsnap_hint.setWordWrap(True)
        self.device_frame.addWidget(self.upsnap_hint)
        snap_layout.addLayout(self.device_frame)

        self.upsnap_module = snap_card
        self._home_modules = {
            "status": self.status_module,
            "vpn": self.vpn_module,
            "upsnap": self.upsnap_module,
        }
        self._home_module_titles = {
            "status": "Verbindungs-Übersicht",
            "vpn": "WireGuard Profile",
            "upsnap": "UpSnap · Netzwerkgeräte",
        }
        self._apply_home_modules()
        dash_layout.addStretch()
        self.nav_stack.addWidget(dash_scroll)

        # ───────────────────────────────────────────────────────────────────
        #  SEITE 1: AKTIVITÄT & LOGS
        # ───────────────────────────────────────────────────────────────────
        act_page = QWidget()
        act_page.setObjectName("actPage")
        act_page.setStyleSheet(f"QWidget#actPage {{ background-color: {C['bg']}; }}")
        act_layout = QVBoxLayout(act_page)
        act_layout.setContentsMargins(22, 18, 22, 22)
        act_layout.setSpacing(14)

        act_hdr = QHBoxLayout()
        act_tbox = QVBoxLayout()
        act_tbox.setSpacing(2)
        act_title = QLabel("Aktivität & Protokolle")
        act_title.setFont(QFont("Segoe UI Variable Display", 17, QFont.Weight.DemiBold))
        act_title.setStyleSheet(f"color: {C['fg']};")
        act_sub = QLabel("Verlauf vergangener VPN-Sitzungen und Echtzeit-Diagnose")
        act_sub.setStyleSheet(f"color: {C['dim']}; font-size: 9pt;")
        act_tbox.addWidget(act_title)
        act_tbox.addWidget(act_sub)
        act_hdr.addLayout(act_tbox)
        act_hdr.addStretch()

        btn_export_top = _make_btn("Support-ZIP exportieren", C["surface"], C["fg"], C["surface_h"], icon_kind="download")
        btn_export_top.clicked.connect(self._export_support)
        act_hdr.addWidget(btn_export_top)
        act_layout.addLayout(act_hdr)

        # Historien-Card
        hist_card = QFrame()
        hist_card.setObjectName("histCard")
        hist_card.setStyleSheet(f"QFrame#histCard {{ background-color: {C['card']}; border: 1px solid {C['border']}; border-radius: 12px; }}")
        self._add_shadow(hist_card, blur=16, alpha=75, offset_y=3)
        hist_vbox = QVBoxLayout(hist_card)
        hist_vbox.setContentsMargins(16, 12, 16, 12)
        hist_vbox.setSpacing(8)

        hist_top = QHBoxLayout()
        hist_lbl = QLabel("Verbindungshistorie")
        hist_lbl.setFont(make_font("Segoe UI Variable Text", 10.5, QFont.Weight.DemiBold))
        hist_top.addWidget(hist_lbl)
        hist_top.addStretch()
        btn_clear_hist = _make_btn("Verlauf leeren", C["surface"], C["red"], C["surface_h"], icon_kind="trash")
        btn_clear_hist.clicked.connect(self._clear_history)
        hist_top.addWidget(btn_clear_hist)
        hist_vbox.addLayout(hist_top)

        hist_scroll = QScrollArea()
        hist_scroll.setWidgetResizable(True)
        hist_scroll.setFrameShape(QFrame.Shape.NoFrame)
        hist_scroll.setMaximumHeight(175)
        self.history_list_widget = QWidget()
        self.history_list_layout = QVBoxLayout(self.history_list_widget)
        self.history_list_layout.setContentsMargins(0, 0, 0, 0)
        self.history_list_layout.setSpacing(4)
        hist_scroll.setWidget(self.history_list_widget)
        hist_vbox.addWidget(hist_scroll)
        act_layout.addWidget(hist_card)

        # Log-Card
        log_card = QFrame()
        log_card.setObjectName("logCard")
        log_card.setStyleSheet(f"QFrame#logCard {{ background-color: {C['card']}; border: 1px solid {C['border']}; border-radius: 12px; }}")
        self._add_shadow(log_card, blur=16, alpha=75, offset_y=3)
        log_vbox = QVBoxLayout(log_card)
        log_vbox.setContentsMargins(16, 12, 16, 14)
        log_vbox.setSpacing(8)

        log_top = QHBoxLayout()
        log_top.setSpacing(8)
        log_lbl = QLabel("Live-Protokoll")
        log_lbl.setFont(make_font("Segoe UI Variable Text", 10.5, QFont.Weight.DemiBold))
        log_top.addWidget(log_lbl)

        self.chk_log_errors = ToggleSwitch("Nur Warnungen & Fehler")
        self.chk_log_errors.stateChanged.connect(lambda: self._on_log_filter_changed())
        log_top.addWidget(self.chk_log_errors)

        log_top.addStretch()
        self.entry_log_search = QLineEdit()
        self.entry_log_search.setPlaceholderText("Log durchsuchen...")
        self.entry_log_search.setClearButtonEnabled(True)
        self.entry_log_search.setFixedWidth(180)
        self.entry_log_search.textChanged.connect(lambda: self._rebuild_log_view())
        log_top.addWidget(self.entry_log_search)

        btn_copy_log = _make_btn("Kopieren", C["surface"], C["fg"], C["surface_h"])
        btn_copy_log.clicked.connect(self._copy_logs)
        log_top.addWidget(btn_copy_log)

        btn_clear_log = _make_btn("Leeren", C["surface"], C["fg"], C["surface_h"])
        btn_clear_log.clicked.connect(self._clear_log_view)
        log_top.addWidget(btn_clear_log)
        log_vbox.addLayout(log_top)

        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMinimumHeight(220)
        log_vbox.addWidget(self.log_text, 1)

        act_layout.addWidget(log_card, 1)
        self.nav_stack.addWidget(act_page)

        # ───────────────────────────────────────────────────────────────────
        #  SEITE 2: EINSTELLUNGEN (Kategorisiert)
        # ───────────────────────────────────────────────────────────────────
        settings_page = QWidget()
        settings_page.setObjectName("settingsScroll")
        settings_page.setObjectName("settingsPage")
        settings_page.setStyleSheet(f"QWidget#settingsPage {{ background-color: {C['bg']}; }}")
        set_outer = QVBoxLayout(settings_page)
        set_outer.setContentsMargins(22, 18, 22, 18)
        set_outer.setSpacing(14)

        set_hdr = QHBoxLayout()
        set_tbox = QVBoxLayout()
        set_tbox.setSpacing(2)
        set_title = QLabel("Einstellungen")
        set_title.setFont(QFont("Segoe UI Variable Display", 17, QFont.Weight.DemiBold))
        set_title.setStyleSheet(f"color: {C['fg']};")
        set_sub = QLabel("Netzwerk, Remote Desktop, Automatisierung und Updates")
        set_sub.setStyleSheet(f"color: {C['dim']}; font-size: 9pt;")
        set_tbox.addWidget(set_title)
        set_tbox.addWidget(set_sub)
        set_hdr.addLayout(set_tbox)
        set_hdr.addStretch()

        save_pill = QLabel("Änderungen werden automatisch gespeichert")
        save_pill.setStyleSheet(
            f"background-color: {C['card']}; color: {C['dim']}; "
            f"border: 1px solid {C['border']}; border-radius: 10px; "
            f"padding: 4px 12px; font-size: 8pt;"
        )
        set_hdr.addWidget(save_pill)
        set_outer.addLayout(set_hdr)

        # Segmented Sub-Tab-Bar
        sub_bar = QFrame()
        sub_bar.setObjectName("settingsSubBar")
        sub_bar.setStyleSheet(f"""
            QFrame#settingsSubBar {{
                background-color: {C['card']};
                border: 1px solid {C['border']};
                border-radius: 10px;
            }}
        """)
        sub_bar_layout = QHBoxLayout(sub_bar)
        sub_bar_layout.setContentsMargins(6, 6, 6, 6)
        sub_bar_layout.setSpacing(6)

        self.settings_sub_btns: List[Tuple[QPushButton, str, str]] = []
        settings_tabs = [
            ("Netzwerk & Tunnel", "shield"),
            ("Remote Desktop", "monitor"),
            ("Zeitplan & Limits", "clock"),
            ("Design & Updates", "palette"),
        ]
        for s_idx, (s_lbl, s_ico) in enumerate(settings_tabs):
            sbtn = QPushButton(" " + s_lbl.replace("&", "&&"))
            sbtn.setCheckable(True)
            sbtn.setCursor(Qt.CursorShape.PointingHandCursor)
            sbtn.setIconSize(QSize(15, 15))
            sbtn.clicked.connect(lambda checked, i=s_idx: self._switch_settings_tab(i))
            self.settings_sub_btns.append((sbtn, s_lbl, s_ico))
            sub_bar_layout.addWidget(sbtn, 1)
        set_outer.addWidget(sub_bar)

        self.settings_stack = QStackedWidget()
        set_outer.addWidget(self.settings_stack, 1)

        def _make_settings_scroll_page() -> Tuple[QScrollArea, QVBoxLayout]:
            sa = QScrollArea()
            sa.setWidgetResizable(True)
            sa.setFrameShape(QFrame.Shape.NoFrame)
            w = QWidget()
            w.setObjectName("settingsBody")
            w.setStyleSheet(f"QWidget#settingsBody {{ background-color: {C['bg']}; }}")
            sa.setWidget(w)
            vl = QVBoxLayout(w)
            vl.setContentsMargins(0, 4, 4, 12)
            vl.setSpacing(14)
            return sa, vl

        def _make_card(title_txt: str, subtitle_txt: str = "") -> Tuple[QFrame, QVBoxLayout]:
            card = QFrame()
            card.setObjectName("settingsCard")
            card.setStyleSheet(f"""
                QFrame#settingsCard {{
                    background-color: {C['card']};
                    border: 1px solid {C['border']};
                    border-radius: 12px;
                }}
            """)
            self._add_shadow(card, blur=16, alpha=70, offset_y=3)
            vl = QVBoxLayout(card)
            vl.setContentsMargins(18, 16, 18, 16)
            vl.setSpacing(12)
            th = QLabel(title_txt)
            th.setFont(make_font("Segoe UI Variable Text", 10.5, QFont.Weight.Bold))
            th.setStyleSheet(f"color: {C['fg']};")
            vl.addWidget(th)
            if subtitle_txt:
                ts = QLabel(subtitle_txt)
                ts.setWordWrap(True)
                ts.setStyleSheet(f"color: {C['dim']}; font-size: 8.5pt;")
                vl.addWidget(ts)
            return card, vl

        # ── Tab 0: Netzwerk & Tunnel ──
        net_scroll, net_page = _make_settings_scroll_page()
        c_srv, l_srv = _make_card("UpSnap & Ziel-Server", "Adresse des Servers für Erreichbarkeitstests und das UpSnap-Backend.")
        srv_row = QHBoxLayout()
        srv_row.setSpacing(10)
        srv_row.addWidget(QLabel("IP / Hostname"))
        self.entry_target_ip = QLineEdit()
        self.entry_target_ip.setPlaceholderText("z. B. 192.168.1.10")
        self.entry_target_ip.editingFinished.connect(self._apply_server_settings)
        srv_row.addWidget(self.entry_target_ip, 1)
        srv_row.addWidget(QLabel("Port"))
        self.entry_target_port = QLineEdit()
        self.entry_target_port.setFixedWidth(78)
        self.entry_target_port.editingFinished.connect(self._apply_server_settings)
        srv_row.addWidget(self.entry_target_port)
        l_srv.addLayout(srv_row)

        http_row = QHBoxLayout()
        http_row.setSpacing(10)
        http_row.addWidget(QLabel("HTTP-Check URL"))
        self.entry_http = QLineEdit()
        self.entry_http.setPlaceholderText("Optional: https://example.com/health")
        self.entry_http.editingFinished.connect(self._on_http_changed)
        http_row.addWidget(self.entry_http, 1)
        l_srv.addLayout(http_row)
        net_page.addWidget(c_srv)

        c_conn, l_conn = _make_card("Verbindungs-Automatik", "Steuert das Verhalten beim Starten der App und bei Verbindungsabbrüchen.")
        self.chk_auto_connect = ToggleSwitch("Automatisch beim Start verbinden")
        self.chk_auto_connect.stateChanged.connect(lambda: self._schedule_save())
        l_conn.addWidget(self.chk_auto_connect)

        self.chk_auto_reconnect = ToggleSwitch("Auto-Reconnect Watchdog bei Tunnel-Verlust")
        self.chk_auto_reconnect.stateChanged.connect(lambda: self._schedule_save())
        l_conn.addWidget(self.chk_auto_reconnect)
        net_page.addWidget(c_conn)

        c_split, l_split = _make_card("Split-Tunnel (Bypass)", "CIDR, IP oder Domain pro Zeile — dieser Traffic wird direkt über das lokale Gateway geleitet.")
        self.split_text = QTextEdit()
        self.split_text.setPlaceholderText("192.168.100.0/24\nexample.com")
        self.split_text.setFixedHeight(92)
        self.split_text.textChanged.connect(self._on_split_changed)
        l_split.addWidget(self.split_text)
        net_page.addWidget(c_split)
        net_page.addStretch()
        self.settings_stack.addWidget(net_scroll)

        # ── Tab 1: Remote Desktop ──
        rdp_scroll, rdp_page = _make_settings_scroll_page()
        c_rdisp, l_rdisp = _make_card("Anzeige & Bildschirm", "Standard-Einstellungen für Windows Remote Desktop (mstsc).")
        rdp_disp = QHBoxLayout()
        rdp_disp.setSpacing(14)
        rdp_disp.addWidget(QLabel("Auflösung"))
        self.cmb_rdp_res = QComboBox()
        self.cmb_rdp_res.addItem("Auto (Fenstergröße)", None)
        for w, h in [(1920, 1080), (1600, 900), (1366, 768), (1280, 720)]:
            self.cmb_rdp_res.addItem(f"{w} × {h}", (w, h))
        self.cmb_rdp_res.currentIndexChanged.connect(lambda: self._schedule_save())
        rdp_disp.addWidget(self.cmb_rdp_res)
        self.chk_rdp_fullscreen = ToggleSwitch("Vollbild")
        self.chk_rdp_fullscreen.stateChanged.connect(lambda: self._schedule_save())
        rdp_disp.addWidget(self.chk_rdp_fullscreen)
        self.chk_rdp_multimon = ToggleSwitch("Alle Monitore")
        self.chk_rdp_multimon.stateChanged.connect(lambda: self._schedule_save())
        rdp_disp.addWidget(self.chk_rdp_multimon)
        rdp_disp.addStretch()
        l_rdisp.addLayout(rdp_disp)
        rdp_page.addWidget(c_rdisp)

        c_rsec, l_rsec = _make_card("Geräteweiterleitung & Authentifizierung", "Erlaubte Ressourcen innerhalb der Remote-Sitzung.")
        rdp_grid = QGridLayout()
        rdp_grid.setSpacing(12)
        self.chk_rdp_clipboard = ToggleSwitch("Zwischenablage teilen")
        self.chk_rdp_clipboard.stateChanged.connect(lambda: self._schedule_save())
        rdp_grid.addWidget(self.chk_rdp_clipboard, 0, 0)
        self.chk_rdp_drives = ToggleSwitch("Lokale Laufwerke einbinden")
        self.chk_rdp_drives.stateChanged.connect(lambda: self._schedule_save())
        rdp_grid.addWidget(self.chk_rdp_drives, 0, 1)
        self.chk_rdp_windows_hello = ToggleSwitch("Windows Hello / Smartcard")
        self.chk_rdp_windows_hello.stateChanged.connect(lambda: self._schedule_save())
        rdp_grid.addWidget(self.chk_rdp_windows_hello, 1, 0)
        self.chk_rdp_webauthn = ToggleSwitch("Passkeys / WebAuthn")
        self.chk_rdp_webauthn.stateChanged.connect(lambda: self._schedule_save())
        rdp_grid.addWidget(self.chk_rdp_webauthn, 1, 1)
        l_rsec.addLayout(rdp_grid)
        rdp_page.addWidget(c_rsec)

        c_rcred, l_rcred = _make_card("Gespeicherte RDP-Zugangsdaten", "Mit Windows DPAPI verschlüsselte Zugangsdaten pro Host verwalten.")
        self.rdp_creds_container = QVBoxLayout()
        self.rdp_creds_container.setSpacing(6)
        l_rcred.addLayout(self.rdp_creds_container)
        rdp_page.addWidget(c_rcred)
        rdp_page.addStretch()
        self.settings_stack.addWidget(rdp_scroll)

        # ── Tab 2: Zeitplan & Limits ──
        sched_scroll, sched_page = _make_settings_scroll_page()
        c_sched, l_sched = _make_card("Zeitgesteuerte Verbindungen", "Tunnel zu festgelegten Uhrzeiten automatisch aktivieren oder trennen.")
        self.chk_schedule = ToggleSwitch("Zeitplan aktivieren")
        self.chk_schedule.stateChanged.connect(lambda: self._schedule_save())
        l_sched.addWidget(self.chk_schedule)

        sched_row = QHBoxLayout()
        sched_row.setSpacing(12)
        sched_row.addWidget(QLabel("Verbinden um"))
        self.entry_sched_connect = QLineEdit()
        self.entry_sched_connect.setPlaceholderText("08:00")
        self.entry_sched_connect.setFixedWidth(82)
        self.entry_sched_connect.editingFinished.connect(self._schedule_save)
        sched_row.addWidget(self.entry_sched_connect)
        sched_row.addSpacing(12)
        sched_row.addWidget(QLabel("Trennen um"))
        self.entry_sched_disconnect = QLineEdit()
        self.entry_sched_disconnect.setPlaceholderText("18:00")
        self.entry_sched_disconnect.setFixedWidth(82)
        self.entry_sched_disconnect.editingFinished.connect(self._schedule_save)
        sched_row.addWidget(self.entry_sched_disconnect)
        sched_row.addStretch()
        l_sched.addLayout(sched_row)
        sched_page.addWidget(c_sched)

        c_bw, l_bw = _make_card("Datenvolumen-Überwachung", "Benachrichtigt dich, sobald eine Sitzung einen Schwellwert überschreitet (0 = aus).")
        bw_row = QHBoxLayout()
        bw_row.setSpacing(10)
        bw_row.addWidget(QLabel("Warnung ab"))
        self.entry_bw = QLineEdit()
        self.entry_bw.setPlaceholderText("0")
        self.entry_bw.setFixedWidth(96)
        self.entry_bw.editingFinished.connect(self._on_bw_changed)
        bw_row.addWidget(self.entry_bw)
        bw_row.addWidget(QLabel("MB pro Session"))
        bw_row.addStretch()
        l_bw.addLayout(bw_row)
        sched_page.addWidget(c_bw)
        sched_page.addStretch()
        self.settings_stack.addWidget(sched_scroll)

        # ── Tab 3: Design & Updates ──
        upd_scroll, upd_page = _make_settings_scroll_page()
        c_theme, l_theme = _make_card("Erscheinungsbild & Übersicht", "Akzentfarbe wird sofort live übernommen.")
        color_row = QHBoxLayout()
        color_row.setSpacing(10)
        color_row.addWidget(QLabel("Akzentfarbe"))
        self.color_group = []
        colors = [
            ("#22d3ee", "Cyan"),
            ("#34d399", "Smaragd"),
            ("#f43f5e", "Koralle"),
            ("#fbbf24", "Bernstein"),
            ("#a855f7", "Violett"),
            ("#6366f1", "Indigo"),
        ]
        for hex_code, name in colors:
            btn = QPushButton("")
            btn.setToolTip(name)
            btn.setFixedSize(28, 28)
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setStyleSheet(
                f"QPushButton {{ background: {hex_code}; border-radius: 14px; border: 2px solid transparent; padding: 0; min-height: 0; }} "
                f"QPushButton:checked {{ border: 3px solid {C['fg']}; }}"
            )
            btn.clicked.connect(lambda checked, h=hex_code, b=btn: self._on_color_selected(h, b))
            self.color_group.append((hex_code, btn))
            color_row.addWidget(btn)
        color_row.addStretch()
        self.btn_customize_home = _make_btn("Übersicht-Module anpassen", C["surface"], C["fg"], C["surface_h"], icon_kind="sliders")
        self.btn_customize_home.clicked.connect(self._show_home_customize_dialog)
        color_row.addWidget(self.btn_customize_home)
        l_theme.addLayout(color_row)
        upd_page.addWidget(c_theme)

        c_upd, l_upd = _make_card("Software-Updates & Wartung", f"Installierte Version: v{APP_VERSION} · Repository: {GITHUB_REPO}")
        mode_txt = "Installierte Anwendung (Setup)" if _is_installed_installation() else (
            "Portable Standalone-EXE" if getattr(sys, "frozen", False) else "Python-Entwicklungsmodus"
        )
        self.update_status_hint = QLabel(f"Installationsmodus: {mode_txt}")
        self.update_status_hint.setStyleSheet(f"color: {C['dim']}; font-size: 9pt;")
        l_upd.addWidget(self.update_status_hint)

        self.update_progress_bar = QProgressBar()
        self.update_progress_bar.setRange(0, 100)
        self.update_progress_bar.setValue(0)
        self.update_progress_bar.hide()
        l_upd.addWidget(self.update_progress_bar)

        upd_btn_row = QHBoxLayout()
        upd_btn_row.setSpacing(10)
        self.btn_update = _make_btn("Nach Updates suchen", C["accent"], "#061014", C["accent_h"], icon_kind="download")
        self.btn_update.clicked.connect(self._on_update_clicked)
        upd_btn_row.addWidget(self.btn_update)

        support_btn = _make_btn("Support-ZIP exportieren", C["surface"], C["fg"], C["surface_h"])
        support_btn.clicked.connect(self._export_support)
        upd_btn_row.addWidget(support_btn)
        upd_btn_row.addStretch()
        l_upd.addLayout(upd_btn_row)
        upd_page.addWidget(c_upd)
        upd_page.addStretch()
        self.settings_stack.addWidget(upd_scroll)

        self.nav_stack.addWidget(settings_page)

        # Standard-Seiten aktivieren
        self._switch_page(0)
        self._switch_settings_tab(0)

        # ── Tastaturkürzel ──
        QShortcut(QKeySequence("Ctrl+K"), self).activated.connect(
            lambda: self._on_connect() if not self.vpn_connected else None)
        QShortcut(QKeySequence("Ctrl+D"), self).activated.connect(
            lambda: self._on_disconnect() if self.vpn_connected else None)
        QShortcut(QKeySequence("Ctrl+L"), self).activated.connect(self._toggle_log)
        QShortcut(QKeySequence("Ctrl+H"), self).activated.connect(self._toggle_history)

        self._refresh_home_dashboard()
        self._refresh_rdp_creds_ui()

    def _switch_page(self, index: int, settings_tab: Optional[int] = None):
        self.nav_stack.setCurrentIndex(index)
        for i, (btn, label, icon_kind) in enumerate(self.nav_buttons):
            active = (i == index)
            btn.setChecked(active)
            fg_col = C["accent"] if active else C["dim"]
            bg_col = _hex_rgba(C["accent"], 0.14) if active else "transparent"
            border_left = f"3px solid {C['accent']}" if active else "3px solid transparent"
            btn.setIcon(_vec_icon(icon_kind, fg_col, 17))
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {bg_col};
                    color: {C['fg'] if active else C['dim']};
                    border: none;
                    border-left: {border_left};
                    border-radius: 7px;
                    padding: 9px 12px;
                    text-align: left;
                    font-size: 9.5pt;
                    font-weight: {'700' if active else '600'};
                }}
                QPushButton:hover {{
                    background-color: {_hex_rgba(C['accent'], 0.10) if active else C['surface']};
                    color: {C['fg']};
                }}
            """)
        if index == 1:
            self._refresh_history_ui()
        if index == 2:
            self._refresh_rdp_creds_ui()
            if settings_tab is not None:
                self._switch_settings_tab(settings_tab)

    def _switch_settings_tab(self, index: int):
        self.settings_stack.setCurrentIndex(index)
        for i, (btn, label, icon_kind) in enumerate(self.settings_sub_btns):
            active = (i == index)
            btn.setChecked(active)
            fg_col = "#061014" if active else C["dim"]
            btn.setIcon(_vec_icon(icon_kind, fg_col, 15))
            if active:
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background-color: {C['accent']};
                        color: #061014;
                        border: none;
                        border-radius: 7px;
                        padding: 7px 12px;
                        font-size: 9pt;
                        font-weight: 700;
                    }}
                    QPushButton:hover {{ background-color: {C['accent_h']}; }}
                """)
            else:
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background-color: transparent;
                        color: {C['dim']};
                        border: none;
                        border-radius: 7px;
                        padding: 7px 12px;
                        font-size: 9pt;
                        font-weight: 600;
                    }}
                    QPushButton:hover {{
                        background-color: {C['surface']};
                        color: {C['fg']};
                    }}
                """)

    def _jump_to_updates(self):
        self._switch_page(2, settings_tab=3)

    def _copy_vpn_ip(self):
        ip_txt = self.vpn_ip_label.text().replace("IP:", "").strip()
        if not ip_txt or ip_txt == "—":
            return
        QApplication.clipboard().setText(ip_txt)
        old = self.vpn_ip_label.text()
        self.vpn_ip_label.setText(f"{ip_txt} (Kopiert)")
        QTimer.singleShot(1400, lambda: self.vpn_ip_label.setText(old) if self.vpn_connected else None)

    def _filter_configs(self, query: str):
        q = query.strip().lower()
        for i in range(self.config_listbox.count()):
            item = self.config_listbox.item(i)
            item.setHidden(bool(q) and q not in item.text().lower())

    def _style_device_filter_pills(self):
        for btn, mode in getattr(self, "_dev_filter_btns", []):
            active = (mode == self._device_filter_mode)
            btn.setChecked(active)
            if active:
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background-color: {_hex_rgba(C['accent'], 0.18)};
                        color: {C['accent']};
                        border: 1px solid {_hex_rgba(C['accent'], 0.5)};
                        border-radius: 14px;
                        padding: 4px 12px;
                        min-height: 18px;
                        font-size: 8.5pt;
                        font-weight: 700;
                    }}
                """)
            else:
                btn.setStyleSheet(f"""
                    QPushButton {{
                        background-color: {C['surface']};
                        color: {C['dim']};
                        border: 1px solid {C['border']};
                        border-radius: 14px;
                        padding: 4px 12px;
                        min-height: 18px;
                        font-size: 8.5pt;
                        font-weight: 600;
                    }}
                    QPushButton:hover {{ color: {C['fg']}; background-color: {C['surface_h']}; }}
                """)

    def _set_device_filter(self, mode: str):
        self._device_filter_mode = mode
        self._style_device_filter_pills()
        self._apply_device_filter()

    def _apply_device_filter(self):
        if not self._last_devices:
            return
        self._devices_hash = ""
        self._show_devices(self._last_devices)

    def _manual_refresh_devices(self):
        if not self.upsnap:
            return
        self.btn_refresh_devices.setEnabled(False)
        self._devices_hash = ""
        self._auto_refresh_tick()
        QTimer.singleShot(800, lambda: self.btn_refresh_devices.setEnabled(True))

    def _refresh_rdp_creds_ui(self):
        if not hasattr(self, "rdp_creds_container"):
            return
        while self.rdp_creds_container.count():
            item = self.rdp_creds_container.takeAt(0)
            w = item.widget() if item else None
            if w:
                w.deleteLater()

        hosts = sorted(set(self._rdp_users.keys()) | set(self._rdp_passwords.keys()))
        if not hosts:
            empty = QLabel("Keine gespeicherten RDP-Zugangsdaten vorhanden.")
            empty.setStyleSheet(f"color: {C['dim']}; font-size: 9pt; padding: 6px 0;")
            self.rdp_creds_container.addWidget(empty)
            return

        for host in hosts:
            row = QFrame()
            row.setStyleSheet(f"QFrame {{ background-color: {C['surface']}; border: 1px solid {C['border']}; border-radius: 8px; }}")
            rl = QHBoxLayout(row)
            rl.setContentsMargins(12, 8, 10, 8)
            rl.setSpacing(10)
            user_txt = self._rdp_users.get(host, "—")
            has_pw = "Passwort gespeichert" if host in self._rdp_passwords else "Nur Benutzername"
            lbl = QLabel(f"<b>{host}</b>  ·  {user_txt}  ({has_pw})")
            lbl.setStyleSheet(f"color: {C['fg']}; font-size: 9pt;")
            rl.addWidget(lbl, 1)
            del_btn = _make_btn("Entfernen", C["card"], C["red"], C["surface_h"])
            del_btn.clicked.connect(lambda checked, h=host: self._delete_rdp_cred(h))
            rl.addWidget(del_btn)
            self.rdp_creds_container.addWidget(row)

    def _delete_rdp_cred(self, host: str):
        self._rdp_users.pop(host, None)
        self._rdp_passwords.pop(host, None)
        self._save_settings()
        self._refresh_rdp_creds_ui()

    def _refresh_theme(self):
        """Wendet eine neu gewählte Akzentfarbe sofort auf die laufende App an."""
        app = QApplication.instance()
        if app:
            app.setStyleSheet(get_global_qss())
        self._switch_page(self.nav_stack.currentIndex())
        self._switch_settings_tab(self.settings_stack.currentIndex())
        self._style_device_filter_pills()
        for b, bg_fn in [
            (self.btn_connect, lambda: _style_btn(self.btn_connect, C["accent"], "#061014", C["accent_h"])),
            (self.sidebar_quick_btn, lambda: _style_btn(
                self.sidebar_quick_btn,
                C["red"] if self.vpn_connected else C["accent"],
                "#ffffff" if self.vpn_connected else "#061014",
                "#fca5a5" if self.vpn_connected else C["accent_h"]
            )),
            (self.btn_login, lambda: _style_btn(self.btn_login, C["accent"], "#061014", C["accent_h"])),
            (self.btn_update, lambda: _style_btn(
                self.btn_update,
                C["green"] if self._update_info else C["accent"],
                "#061014",
                "#6ee7b7" if self._update_info else C["accent_h"]
            )),
        ]:
            if b:
                bg_fn()
        self._refresh_home_dashboard()

    def _normalize_home_modules(self):
        available = list(self._home_modules.keys())
        order = [key for key in self._home_module_order if key in available]
        for key in available:
            if key not in order:
                order.append(key)
        self._home_module_order = order
        for key in available:
            self._home_module_visibility.setdefault(key, True)

    def _apply_home_modules(self):
        if not hasattr(self, "home_modules_layout"):
            return
        self._normalize_home_modules()
        module_widgets = set(self._home_modules.values())

        while self.home_modules_layout.count():
            item = self.home_modules_layout.takeAt(0)
            widget = item.widget() if item else None
            if widget:
                widget.setParent(None)
                if widget not in module_widgets:
                    widget.deleteLater()

        visible_keys = [key for key in self._home_module_order if self._home_module_visibility.get(key, True)]
        any_visible = bool(visible_keys)
        if any_visible:
            for key in visible_keys:
                widget = self._home_modules.get(key)
                if not widget:
                    continue
                widget.show()
                self.home_modules_layout.addWidget(widget)

        if not any_visible:
            empty = QLabel("Keine Module aktiv. Startseite anpassen, um Module einzublenden.")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setStyleSheet(f"""
                color: {C['dim']};
                background-color: {C['card']};
                border: 1px dashed {C['border_l']};
                border-radius: 8px;
                padding: 22px;
            """)
            self.home_modules_layout.addWidget(empty)

    def _show_home_customize_dialog(self):
        self._normalize_home_modules()

        dlg = QDialog(self)
        dlg.setWindowTitle("Startseite anpassen")
        dlg.setMinimumWidth(440)
        dlg.setStyleSheet(f"QDialog {{ background-color: {C['card']}; }}")

        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        title = QLabel("Module")
        title.setFont(QFont("Segoe UI Variable Text", 12, QFont.Weight.DemiBold))
        title.setStyleSheet(f"color: {C['fg']};")
        layout.addWidget(title)

        module_list = QListWidget()
        module_list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        module_list.setStyleSheet(f"""
            QListWidget {{
                background-color: {C['surface']};
                border: 1px solid {C['border']};
                border-radius: 8px;
                padding: 4px;
            }}
            QListWidget::item {{
                min-height: 30px;
                padding: 5px 8px;
            }}
        """)
        for key in self._home_module_order:
            item = QListWidgetItem(self._home_module_titles.get(key, key))
            item.setData(Qt.ItemDataRole.UserRole, key)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(
                Qt.CheckState.Checked
                if self._home_module_visibility.get(key, True)
                else Qt.CheckState.Unchecked
            )
            module_list.addItem(item)
        if module_list.count():
            module_list.setCurrentRow(0)
        layout.addWidget(module_list)

        move_row = QHBoxLayout()
        move_row.setSpacing(8)
        btn_up = _make_btn("Nach oben", C["surface"], C["fg"], C["surface_h"])
        btn_down = _make_btn("Nach unten", C["surface"], C["fg"], C["surface_h"])
        btn_reset = _make_btn("Zuruecksetzen", C["surface"], C["fg"], C["surface_h"])
        move_row.addWidget(btn_up)
        move_row.addWidget(btn_down)
        move_row.addStretch()
        move_row.addWidget(btn_reset)
        layout.addLayout(move_row)

        def move_current(delta: int):
            row = module_list.currentRow()
            new_row = row + delta
            if row < 0 or new_row < 0 or new_row >= module_list.count():
                return
            item = module_list.takeItem(row)
            module_list.insertItem(new_row, item)
            module_list.setCurrentRow(new_row)

        def reset_modules():
            module_list.clear()
            defaults = ["status", "vpn", "upsnap"]
            for key in defaults:
                if key not in self._home_modules:
                    continue
                item = QListWidgetItem(self._home_module_titles.get(key, key))
                item.setData(Qt.ItemDataRole.UserRole, key)
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Checked)
                module_list.addItem(item)
            if module_list.count():
                module_list.setCurrentRow(0)

        btn_up.clicked.connect(lambda: move_current(-1))
        btn_down.clicked.connect(lambda: move_current(1))
        btn_reset.clicked.connect(reset_modules)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Uebernehmen")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Abbrechen")
        buttons.button(QDialogButtonBox.StandardButton.Ok).setStyleSheet(
            f"background: {C['accent']}; color: #000; border-radius: 6px; padding: 7px 14px;")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setStyleSheet(
            f"background: {C['surface']}; color: {C['fg']}; border-radius: 6px; padding: 7px 14px;")
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        order: List[str] = []
        visibility = {}
        for i in range(module_list.count()):
            item = module_list.item(i)
            key = item.data(Qt.ItemDataRole.UserRole)
            if not key:
                continue
            order.append(key)
            visibility[key] = item.checkState() == Qt.CheckState.Checked
        self._home_module_order = order
        self._home_module_visibility = visibility
        self._apply_home_modules()
        self._schedule_save()

    # ── Win11 UI-Helfer ────────────────────────────────────────────────────

    @staticmethod
    def _sub_section_label(text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setStyleSheet(f"color: {C['accent']}; font-size: 9pt; font-weight: bold; text-transform: uppercase; letter-spacing: 0.5px;")
        return lbl

    @staticmethod
    def _hline() -> QFrame:
        line = QFrame()
        line.setFrameShape(QFrame.Shape.NoFrame)
        line.setFixedHeight(1)
        line.setStyleSheet(f"background-color: {C['border']}; border: none;")
        return line

    def _on_color_selected(self, hex_code: str, btn: QPushButton):
        for h, b in self.color_group:
            b.setChecked(b == btn)
        self.accent_color_pref = hex_code
        _apply_accent_color(hex_code)
        self._refresh_theme()
        self._schedule_save()

    # ── Status ─────────────────────────────────────────────────────────────

    def _set_status(self, text: str, color: str):
        self._status_color = color
        self._status_text = text
        is_active = color in (C["green"], C["yellow"], C["orange"])
        self.status_dot.set_color(color)
        self.status_dot.set_pulsing(is_active)
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color: {color}; background: transparent;")
        if hasattr(self, "sidebar_dot"):
            self.sidebar_dot.set_color(color)
            self.sidebar_dot.set_pulsing(is_active)
            self.sidebar_status_lbl.setText(text)
            self.sidebar_status_lbl.setStyleSheet(f"color: {color}; font-weight: 700; font-size: 9.5pt;")
        self._update_window_title()
        self._refresh_home_dashboard()

    def _refresh_home_dashboard(self):
        if not hasattr(self, "hero_sub_label"):
            return

        tn = extract_tunnel_name(self.active_config) if self.active_config else ""
        if self.vpn_connected:
            sub = f"Aktiver Tunnel: {tn}" if tn else "WireGuard-Tunnel ist aktiv"
            if TARGET_IP:
                sub += f"  ·  Ziel: {TARGET_IP}:{TARGET_PORT}"
            self.hero_sub_label.setText(sub)
        elif self._status_text in ("Verbinde...", "Trenne...", "Abbreche...") or "Reconnect" in self._status_text:
            sel = self.config_listbox.currentRow() if hasattr(self, "config_listbox") else -1
            sel_name = extract_tunnel_name(self.configs[sel][1]) if (0 <= sel < len(self.configs)) else ""
            self.hero_sub_label.setText(f"Tunnel wird verarbeitet: {sel_name}" if sel_name else "Verbindungsvorgang läuft...")
        else:
            self.hero_sub_label.setText("Bereit — Wähle ein WireGuard-Profil zum Verbinden")

        if hasattr(self, "upsnap_target_chip"):
            if TARGET_IP:
                self.upsnap_target_chip.setText(f"{TARGET_IP}:{TARGET_PORT}")
            else:
                self.upsnap_target_chip.setText("Server konfigurieren")

        if hasattr(self, "sidebar_tunnel_lbl"):
            if self.vpn_connected and tn:
                self.sidebar_tunnel_lbl.setText(f"Tunnel: {tn}")
                self.sidebar_duration_lbl.setText(self.duration_label.text() if self.duration_label.text() != "--:--:--" else "")
                self.sidebar_quick_btn.setText("Trennen")
                _style_btn(self.sidebar_quick_btn, C["red"], "#ffffff", "#fca5a5")
                self.sidebar_quick_btn.setIcon(_vec_icon("power", "#ffffff", 15))
                self.sidebar_quick_btn.setEnabled(self.btn_disconnect.isEnabled())
            else:
                self.sidebar_tunnel_lbl.setText("Kein Tunnel aktiv")
                self.sidebar_duration_lbl.setText("")
                self.sidebar_quick_btn.setText("Verbinden")
                _style_btn(self.sidebar_quick_btn, C["accent"], "#061014", C["accent_h"])
                self.sidebar_quick_btn.setIcon(_vec_icon("power", "#061014", 15))
                self.sidebar_quick_btn.setEnabled(bool(self.configs) and self.btn_connect.isEnabled())

    # ── Log ────────────────────────────────────────────────────────────────

    def _toggle_log(self):
        if hasattr(self, "nav_stack"):
            if self.nav_stack.currentIndex() == 1:
                self._switch_page(0)
            else:
                self._switch_page(1)

    def _on_log_filter_changed(self):
        self._log_filter_errors_only = self.chk_log_errors.isChecked()
        self._rebuild_log_view()

    @staticmethod
    def _format_log_html(entry: str) -> str:
        esc = (entry.replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;"))
        low = entry.lower()
        if any(w in low for w in ("fehler", "error", "fehlgeschlagen", "abgebrochen", "kritisch")):
            col = C["red"]
        elif any(w in low for w in ("warn", "timeout", "nicht erreichbar", "abgelaufen")):
            col = C["yellow"]
        elif any(w in low for w in ("verbunden", "erfolgreich", "abgeschlossen", "angemeldet", "aktiv")):
            col = C["green"]
        else:
            col = C["dim"]
        if esc.startswith("[") and "]" in esc[:14]:
            ts_end = esc.index("]") + 1
            return (f'<span style="color:#64748b;">{esc[:ts_end]}</span>'
                    f'<span style="color:{col};">{esc[ts_end:]}</span>')
        return f'<span style="color:{col};">{esc}</span>'

    def _entry_matches_log_filter(self, entry: str) -> bool:
        if self._log_filter_errors_only:
            low = entry.lower()
            if not any(w in low for w in ("fehler", "error", "warn", "fehlgeschlagen", "timeout", "abgebrochen")):
                return False
        q = self.entry_log_search.text().strip().lower() if hasattr(self, "entry_log_search") else ""
        if q and q not in entry.lower():
            return False
        return True

    def _rebuild_log_view(self):
        if not hasattr(self, "log_text"):
            return
        self.log_text.clear()
        html_lines = [
            self._format_log_html(e)
            for e in self._log_entries
            if self._entry_matches_log_filter(e)
        ]
        if html_lines:
            self.log_text.setHtml("<br>".join(html_lines))
        sb = self.log_text.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _append_log(self, msg: str):
        entry = f"[{time.strftime('%H:%M:%S')}] {msg}"
        self._log_entries.append(entry)
        if len(self._log_entries) > 500:
            self._log_entries = self._log_entries[-500:]
        if not hasattr(self, "log_text"):
            return
        if self._entry_matches_log_filter(entry):
            self.log_text.append(self._format_log_html(entry))
            doc = self.log_text.document()
            if doc.blockCount() > 500:
                cursor = self.log_text.textCursor()
                cursor.movePosition(cursor.MoveOperation.Start)
                cursor.movePosition(cursor.MoveOperation.Down,
                                    cursor.MoveMode.KeepAnchor,
                                    doc.blockCount() - 500)
                cursor.removeSelectedText()
            sb = self.log_text.verticalScrollBar()
            sb.setValue(sb.maximum())

    def _copy_logs(self):
        txt = "\n".join(self._log_entries)
        if txt:
            QApplication.clipboard().setText(txt)
            self._notify("Protokoll", "Logs wurden in die Zwischenablage kopiert.")

    def _clear_log_view(self):
        self._log_entries.clear()
        self.log_text.clear()

    # ── Configs ────────────────────────────────────────────────────────────

    def _tray_quick_connect(self, config_path: str):
        for i in range(self.config_listbox.count()):
            if i < len(self.configs) and self.configs[i][1] == config_path:
                self.config_listbox.setCurrentRow(i)
                break
        self._on_connect()

    def _load_configs(self):
        self.configs = collect_all_configs()
        self.config_listbox.clear()
        self.tray_connect_menu.clear()
        if not self.configs:
            empty_item = QListWidgetItem(
                "  Keine WireGuard-Profile gefunden – lege eine .conf-Datei neben die App "
                "oder importiere sie in WireGuard.")
            empty_item.setFlags(Qt.ItemFlag.NoItemFlags)
            empty_item.setForeground(QColor(C["dim"]))
            self.config_listbox.addItem(empty_item)
            self.btn_connect.setEnabled(False)
            if hasattr(self, "vpn_count_badge"):
                self.vpn_count_badge.setText("0 Profile")
            act_none = QAction("Keine Konfigurationen gefunden", self)
            act_none.setEnabled(False)
            self.tray_connect_menu.addAction(act_none)
        else:
            for name, path in self.configs:
                item = QListWidgetItem(f"  {name}")
                item.setData(Qt.ItemDataRole.UserRole, path)
                self.config_listbox.addItem(item)
                act = QAction(name, self)
                act.triggered.connect(lambda checked, p=path: self._tray_quick_connect(p))
                self.tray_connect_menu.addAction(act)
            self.config_listbox.setCurrentRow(0)
            self.btn_connect.setEnabled(not self.vpn_connected)
            if hasattr(self, "vpn_count_badge"):
                n = len(self.configs)
                self.vpn_count_badge.setText(f"{n} {'Profil' if n == 1 else 'Profile'}")
            if hasattr(self, "entry_wg_search") and self.entry_wg_search.text():
                self._filter_configs(self.entry_wg_search.text())
        self._refresh_home_dashboard()

    # ── Auto-Update ────────────────────────────────────────────────────────

    def _check_update_bg(self, manual: bool = False):
        try:
            info = check_for_update(raise_on_error=manual)
            if info:
                self._update_info = info
                self.sig.update_available_signal.emit(info)
                if manual:
                    self.sig.update_prompt_signal.emit(info)
            else:
                if manual:
                    self.sig.update_not_found_signal.emit(APP_VERSION)
        except Exception as e:
            if manual:
                self.sig.update_check_failed_signal.emit(str(e))
            else:
                log(f"Hintergrund-Update-Check fehlgeschlagen: {e}", "warning")

    def _show_update_btn(self, info: dict):
        tag = info["tag"]
        size_mb = info.get("size", 0) / (1024 * 1024)
        text = f"Update {tag} installieren ({size_mb:.1f} MB)"
        self.btn_update.setText(text)
        _style_btn(self.btn_update, C["green"], "#061014", "#6ee7b7")
        self.btn_update.setIcon(_vec_icon("download", "#061014", 15))
        self.btn_update.setEnabled(True)
        if hasattr(self, "sidebar_update_btn"):
            self.sidebar_update_btn.setText(f"Update {tag} verfügbar")
            self.sidebar_update_btn.show()
        if hasattr(self, "update_status_hint"):
            self.update_status_hint.setText(f"Neue Version {tag} ({size_mb:.1f} MB) bereit zur Installation.")
            self.update_status_hint.setStyleSheet(f"color: {C['green']}; font-size: 9pt; font-weight: 600;")
        if hasattr(self, '_tray') and self._tray and self._tray.isVisible():
            self._tray.showMessage(
                "VPN Connect Update",
                f"Neue Version {tag} ist verfügbar.",
                QSystemTrayIcon.MessageIcon.Information,
                4000
            )

    def _on_update_clicked(self):
        if self._update_info:
            self._start_update_download(self._update_info)
        else:
            self.btn_update.setEnabled(False)
            self.btn_update.setText("Suche nach Updates...")
            threading.Thread(target=self._check_update_bg, kwargs={"manual": True}, daemon=True).start()

    def _on_update_not_found(self, current_ver: str):
        self.btn_update.setEnabled(True)
        self.btn_update.setText("Nach Updates suchen")
        QMessageBox.information(
            self, "Update-Prüfung",
            f"Sie nutzen bereits die neueste Version (v{current_ver})."
        )

    def _on_update_check_failed(self, err_msg: str):
        self.btn_update.setEnabled(True)
        self.btn_update.setText("Nach Updates suchen")
        QMessageBox.warning(
            self, "Update-Prüfung",
            f"Update-Prüfung fehlgeschlagen:\n{err_msg}\n\nBitte prüfen Sie Ihre Internetverbindung."
        )

    def _on_update_prompt(self, info: dict):
        self._start_update_download(info)

    def _on_update_progress_pct(self, pct: int):
        if hasattr(self, "update_progress_bar"):
            self.update_progress_bar.show()
            self.update_progress_bar.setValue(max(0, min(100, pct)))

    def _start_update_download(self, info: dict):
        if not getattr(sys, 'frozen', False):
            QMessageBox.information(
                self, "Update verfügbar",
                f"Version {info['tag']} ist auf GitHub verfügbar!\n\n"
                f"Ein automatisches Update wird nur in der kompilierten EXE-Version unterstützt."
            )
            return

        reply = QMessageBox.question(
            self, "Update verfügbar",
            f"Neue Version {info['tag']} herunterladen und installieren?\n\n"
            f"Die Anwendung wird nach dem Update automatisch neu gestartet.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return

        self.btn_update.setEnabled(False)
        self.btn_update.setText("Lade herunter...")
        if hasattr(self, "update_progress_bar"):
            self.update_progress_bar.setValue(0)
            self.update_progress_bar.show()

        def work():
            temp_dir = _secure_work_dir()
            original_name = _safe_asset_name(
                info.get("name", ""), fallback=f"VPN_Connect_update_{os.getpid()}.exe")
            dest = os.path.join(temp_dir, original_name)
            expected_sha = info.get("sha")
            expected_size = info.get("size", 0)

            def progress(done, total):
                if total > 0:
                    pct = int(done / total * 100)
                    self.sig.update_progress_signal.emit(
                        f"{pct}% ({done // 1024 // 1024}/{total // 1024 // 1024} MB)")
                    self.sig.update_progress_pct_signal.emit(pct)

            if expected_sha:
                log(f"Erwartete SHA256: {expected_sha}")
            else:
                log("Keine SHA256 im Release gefunden – Download ohne Hash-Check.", "warning")

            ok = download_update(info["url"], dest, progress,
                                 expected_size=expected_size,
                                 expected_sha=expected_sha)
            if ok:
                self.sig.apply_update_signal.emit(dest)
            else:
                self.sig.update_failed_signal.emit()

        threading.Thread(target=work, daemon=True).start()

    def _on_update_failed(self):
        self.btn_update.setEnabled(True)
        if hasattr(self, "update_progress_bar"):
            self.update_progress_bar.hide()
        if self._update_info:
            self._show_update_btn(self._update_info)
        else:
            self.btn_update.setText("Nach Updates suchen")
            _style_btn(self.btn_update, C["accent"], "#061014", C["accent_h"])
        QMessageBox.critical(self, "Update", "Update-Download oder -Installation ist fehlgeschlagen.")

    def _apply_update(self, new_exe: str):
        self.btn_update.setEnabled(False)
        self.btn_update.setText("Installiere Update...")
        active_config = self.active_config

        def work():
            log("Installiere Update...")
            try:
                if active_config:
                    disconnect_vpn(active_config)
                self._remove_split_routes()
                if apply_update(new_exe, exit_app=False):
                    self.sig.update_ready_to_exit_signal.emit()
                else:
                    self.sig.update_failed_signal.emit()
            except Exception as e:
                log(f"Update-Installation fehlgeschlagen: {e}", "error")
                self.sig.update_failed_signal.emit()

        threading.Thread(target=work, daemon=True).start()

    def _exit_for_update(self):
        self._save_settings()
        _stop_dialog_dismisser()
        global _mutex
        if _mutex:
            try:
                ctypes.windll.kernel32.CloseHandle(_mutex)
                _mutex = None
            except Exception:
                pass
        QApplication.quit()
        sys.exit(0)

    # ── VPN Connect ────────────────────────────────────────────────────────

    def _on_connect(self):
        sel = self.config_listbox.currentRow()
        if sel < 0 or not self.configs:
            return
        _, path = self.configs[sel]
        self.btn_connect.setEnabled(False)
        self.btn_cancel.show()
        self._set_status("Verbinde...", C["yellow"])

        # Snapshot der aktuellen Einstellungen für den Worker-Thread
        _target_ip, _target_port = TARGET_IP, TARGET_PORT

        def work():
            global _active_config
            r = connect_vpn(path)
            if _cancel_event.is_set():
                if r:
                    disconnect_vpn(r)
                self.sig.disconnected_signal.emit()
                self.sig.cancel_done_signal.emit()
                return
            if r:
                self.active_config = r
                _active_config = r
                self.vpn_connected = True
                ok = check_connection(_target_ip, _target_port, retries=5, delay=2.0)
                self.sig.connected_signal.emit(ok)
            else:
                self.sig.disconnected_signal.emit()
            self.sig.cancel_done_signal.emit()
        threading.Thread(target=work, daemon=True).start()

    def _on_cancel(self):
        log("Abbrechen angefordert...")
        _cancel_event.set()
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.setText("Abbreche...")
        self._set_status("Abbreche...", C["orange"])

    def _connected(self, reachable: bool):
        self._set_status("Verbunden", C["green"])
        self.btn_connect.setEnabled(False)
        self.btn_disconnect.setEnabled(True)
        self.btn_browser.setEnabled(reachable)

        # Externen-Tunnel-Polling stoppen (wir wissen jetzt, dass wir verbunden sind)
        self._external_tunnel_timer.stop()
        if reachable:
            log(f"Ziel {TARGET_IP}:{TARGET_PORT} erreichbar.")
        else:
            log("Ziel noch nicht erreichbar.", "warning")

        # Duration-Timer starten
        self._connect_time = time.time()
        self.duration_label.setText("00:00:00")
        self.duration_label.setStyleSheet(f"color: {C['green']};")
        self._duration_timer.start()

        # Ping starten
        self.ping_label.setText("...")
        self.ping_label.setStyleSheet(f"color: {C['dim']};")
        self._ping_timer.start()
        self._ping_tick()  # sofort einmal pingen

        # Transfer-Stats starten
        self._session_rx = 0
        self._session_tx = 0
        self._bw_alerted = False
        self.transfer_label.setText("↓ 0 B  ↑ 0 B")
        self.transfer_label.setStyleSheet(f"color: {C['fg']};")
        self._transfer_timer.start()
        self._transfer_tick()

        # Watchdog starten
        self._reconnect_retries = 0
        if self.chk_auto_reconnect.isChecked():
            self._watchdog_timer.start()

        # Config-Auswahl speichern
        self._save_settings()

        # Verbindungshistorie starten
        sel = self.config_listbox.currentRow()
        self._session_config_name = self.configs[sel][0].strip() if self.configs and sel >= 0 else "?"
        self._session_start_time = time.time()

        # VPN-IP ermitteln
        if self.active_config:
            tn = extract_tunnel_name(self.active_config)
            threading.Thread(target=self._fetch_vpn_ip, args=(tn,), daemon=True).start()
            self._update_window_title(tn)
            self._apply_split_routes()
        else:
            self._update_window_title()

        # Toast-Benachrichtigung
        self._notify("VPN verbunden", f"{self._session_config_name} – Verbunden!")

        # Tray-Tooltip
        if hasattr(self, '_tray') and self._tray:
            tip = "VPN Connect - Verbunden"
            if self.active_config:
                tip += f" ({extract_tunnel_name(self.active_config)})"
            self._tray.setToolTip(tip)
            self._tray_act_toggle.setText("Trennen")
            self._tray_act_toggle.setVisible(True)
            self.tray_connect_menu.menuAction().setVisible(False)
        self._update_window_title()

        # Auto-Login bei UpSnap
        QTimer.singleShot(500, lambda: self.sig.auto_login_signal.emit())
        self._refresh_home_dashboard()

    def _disconnected(self):
        self._set_status("Getrennt", C["red"])
        self.btn_connect.setEnabled(True)
        self.btn_disconnect.setEnabled(False)
        self.btn_browser.setEnabled(False)
        self.btn_cancel.hide()
        self.btn_cancel.setEnabled(True)
        self.btn_cancel.setText("Abbrechen")
        self.vpn_connected = False
        self.active_config = None

        # Timer stoppen
        self._duration_timer.stop()
        self.duration_label.setText("--:--:--")
        self.duration_label.setStyleSheet(f"color: {C['dim']};")
        self._ping_timer.stop()
        self.ping_label.setText("-- ms")
        self.ping_label.setStyleSheet(f"color: {C['dim']};")
        self._session_rx = 0
        self._session_tx = 0
        self.vpn_ip_label.setText("—")
        self.vpn_ip_label.setStyleSheet(f"color: {C['dim']};")
        self._watchdog_timer.stop()
        self._transfer_timer.stop()
        self.transfer_label.setText("↓ 0 B  ↑ 0 B")
        self.transfer_label.setStyleSheet(f"color: {C['dim']};")
        self._stop_auto_refresh()
        self._refresh_in_progress = False
        self._active_ops.clear()

        # Externen-Tunnel-Polling wieder starten (erkennt extern gestartete Tunnel)
        self._external_tunnel_timer.start()

        # History-Eintrag abschließen
        if self._session_start_time > 0:
            duration = int(time.time() - self._session_start_time)
            self._add_history_entry(self._session_config_name, self._session_start_time, duration)
            self._session_start_time = 0
        self._refresh_home_dashboard()

        # Toast
        self._notify("VPN getrennt", "Verbindung wurde beendet.")

        # Tray-Tooltip
        if hasattr(self, '_tray') and self._tray:
            self._tray.setToolTip(f"VPN Connect - Getrennt")
            self._tray_act_toggle.setText("Verbinden")
            self._tray_act_toggle.setVisible(False)
            self.tray_connect_menu.menuAction().setVisible(True)

        self._update_window_title()
        self._remove_split_routes()

    # ── VPN Disconnect ─────────────────────────────────────────────────────

    def _on_disconnect(self):
        self.btn_disconnect.setEnabled(False)
        self._set_status("Trenne...", C["yellow"])

        # Watchdog SOFORT stoppen – verhindert Auto-Reconnect während manuellem Trennen
        self._watchdog_timer.stop()
        self._reconnect_retries = 0

        def work():
            global _active_config
            if self.active_config:
                disconnect_vpn(self.active_config)
                _active_config = None
            self._remove_split_routes()
            self.sig.disconnected_signal.emit()

        threading.Thread(target=work, daemon=True).start()

    # ── Browser ────────────────────────────────────────────────────────────

    def _on_open_browser(self):
        if not _is_valid_host(TARGET_IP):
            log("Web-UI nicht geöffnet: Ziel-IP/Hostname fehlt oder ist ungültig.", "error")
            return
        url = f"http://{TARGET_IP}:{TARGET_PORT}"
        log(f"Oeffne {url}...")

        try:
            subprocess.Popen([_resolve_executable("rundll32"), "url.dll,FileProtocolHandler", url])
            log("Browser geöffnet (rundll32).")
            return
        except Exception as e:
            log(f"rundll32 fehlgeschlagen: {e}", "warning")

        try:
            subprocess.Popen([_resolve_executable("explorer"), url])
            log("Browser geöffnet (explorer).")
            return
        except Exception as e:
            log(f"explorer fehlgeschlagen: {e}", "warning")

        try:
            import webbrowser
            webbrowser.open(url)
            log("Browser geöffnet (webbrowser).")
        except Exception as e:
            log(f"Browser-Fehler: {e}", "error")

    # ── Settings / Credentials ─────────────────────────────────────────────

    _CRED_FILE = os.path.join(_base_dir, "vpn_settings.json")
    _last_settings_payload: Optional[str] = None

    def _read_settings_file(self) -> dict:
        """Settings-Datei lesen. Gibt {} zurück bei Fehler oder fehlender Datei."""
        try:
            with _settings_lock:
                if os.path.exists(self._CRED_FILE):
                    with open(self._CRED_FILE, "r", encoding="utf-8") as f:
                        return json.load(f)
        except Exception:
            pass
        return {}

    def _write_settings_file(self, data: dict) -> None:
        """Settings-Datei atomar schreiben (nur wenn sich etwas geändert hat;
        Zugriff auf SYSTEM + Administratoren beschränkt)."""
        payload = json.dumps(data, indent=2)
        if payload == self._last_settings_payload:
            return
        tmp = self._CRED_FILE + ".tmp"
        with _settings_lock:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(payload)
            _restrict_file_acl(tmp)          # ACL der Temp-Datei geht beim Ersetzen auf das Ziel über
            os.replace(tmp, self._CRED_FILE)
            self._last_settings_payload = payload

    def _save_settings(self):
        """Alle Einstellungen atomar in eine Datei speichern."""
        if getattr(self, '_loading', False):
            return
        self._save_timer.stop()  # sofort, wenn explizit aufgerufen
        u = self.entry_user.text().strip()
        p = self.entry_pass.text().strip()
        save_upsnap_credentials = self._remember_upsnap_credentials
        stored_user = u if save_upsnap_credentials else ""
        stored_pw = p if save_upsnap_credentials else ""
        enc_pw = _dpapi_protect(stored_pw)
        # RDP-Passwoerter: aus Base64 decodieren, dann DPAPI sichern
        rdp_pw_enc: dict = {}
        rdp_pw_fallback: dict = {}
        for host, pw_b64 in self._rdp_passwords.items():
            try:
                pw_plain = base64.b64decode(pw_b64.encode("ascii")).decode("utf-8")
            except Exception:
                pw_plain = ""
            if pw_plain:
                enc = _dpapi_protect(pw_plain)
                if enc:
                    rdp_pw_enc[host] = enc
                else:
                    rdp_pw_fallback[host] = pw_b64

        try:
            port_txt = self.entry_target_port.text().strip()
            port_val = int(port_txt) if port_txt else TARGET_PORT
        except ValueError:
            port_val = TARGET_PORT

        try:
            data = self._read_settings_file()
            data.update({
                "v": 2,
                "user": stored_user,
                "pw_enc": enc_pw,
                "remember_upsnap_credentials": save_upsnap_credentials,
                "accent_color": self.accent_color_pref,
                "home_module_order": self._home_module_order,
                "home_module_visibility": self._home_module_visibility,
                "last_config": self.config_listbox.currentRow(),
                "auto_reconnect": self.chk_auto_reconnect.isChecked(),
                "auto_connect": self.chk_auto_connect.isChecked(),
                "favorites": self._favorites,
                "rdp_users": self._rdp_users,
                "rdp_passwords_enc": rdp_pw_enc,
                "target_ip": self.entry_target_ip.text().strip(),
                "target_port": port_val,
                "rdp_resolution": self.cmb_rdp_res.currentData(),
                "rdp_fullscreen": self.chk_rdp_fullscreen.isChecked(),
                "rdp_multimon": self.chk_rdp_multimon.isChecked(),
                "rdp_clipboard": self.chk_rdp_clipboard.isChecked(),
                "rdp_drives": self.chk_rdp_drives.isChecked(),
                "rdp_windows_hello": self.chk_rdp_windows_hello.isChecked(),
                "rdp_webauthn": self.chk_rdp_webauthn.isChecked(),
                "split_excludes": self._split_excludes,
                "schedule_enable": self._schedule_enable,
                "schedule_connect": self._schedule_connect,
                "schedule_disconnect": self._schedule_disconnect,
                "bw_threshold_mb": self._bw_threshold_mb,
                "http_check_url": self._http_check_url,
            })
            # Altlasten entfernen: Klartext-/Base64-Passwörter werden nie mehr gespeichert
            for legacy_key in ("pw_b64", "pw", "rdp_passwords"):
                data.pop(legacy_key, None)
            self._write_settings_file(data)
        except OSError:
            pass

    def _schedule_save(self):
        if getattr(self, '_loading', False):
            return
        if hasattr(self, "chk_schedule"):
            self._schedule_enable = self.chk_schedule.isChecked()
        if hasattr(self, "entry_sched_connect"):
            self._schedule_connect = self.entry_sched_connect.text().strip()
        if hasattr(self, "entry_sched_disconnect"):
            self._schedule_disconnect = self.entry_sched_disconnect.text().strip()
        if hasattr(self, "entry_bw"):
            try:
                self._bw_threshold_mb = max(0, int(self.entry_bw.text().strip() or 0))
            except ValueError:
                self._bw_threshold_mb = 0
        if hasattr(self, "entry_http"):
            self._http_check_url = self.entry_http.text().strip()
        if hasattr(self, "split_text"):
            txt = self.split_text.toPlainText().strip()
            self._split_excludes = [line.strip() for line in txt.splitlines() if line.strip()]
        self._save_timer.start()

    def _load_credentials(self):
        self._loading = True
        _auto_connect = False
        try:
            d = self._read_settings_file()
            if d:
                self._remember_upsnap_credentials = d.get("remember_upsnap_credentials", True)
                self.entry_user.setText(d.get("user", ""))

                # Passwort: bevorzugt DPAPI, sonst Base64, sonst Plaintext
                pw_plain = ""
                if d.get("pw_enc"):
                    pw_plain = _dpapi_unprotect(d.get("pw_enc", ""))
                if not pw_plain and d.get("pw_b64"):
                    try:
                        pw_plain = base64.b64decode(d["pw_b64"].encode("ascii")).decode("utf-8")
                    except Exception:
                        pw_plain = ""
                if not pw_plain and d.get("pw"):
                    pw_plain = d["pw"]
                    QTimer.singleShot(500, self._save_settings)  # Migriert auf DPAPI
                if d.get("pw_b64") or d.get("rdp_passwords"):
                    QTimer.singleShot(500, self._save_settings)  # entfernt Base64-Altlasten
                self.entry_pass.setText(pw_plain)

                # Letzte Config
                idx = d.get("last_config", 0)
                if 0 <= idx < self.config_listbox.count():
                    self.config_listbox.setCurrentRow(idx)

                # Auto-Reconnect
                self.chk_auto_reconnect.setChecked(d.get("auto_reconnect", False))

                # Auto-Connect
                self.chk_auto_connect.setChecked(d.get("auto_connect", False))

                # Favoriten & RDP-User & RDP-Passwörter
                self._favorites = d.get("favorites", [])
                self._rdp_users = d.get("rdp_users", {})
                self._rdp_passwords = {}
                # Fallback (alt/DPAPI fehlgeschlagen) laden
                fallback_rdp = d.get("rdp_passwords", {})
                if fallback_rdp:
                    self._rdp_passwords.update(fallback_rdp)
                # Mit DPAPI-geschützten überschreiben
                rdp_enc = d.get("rdp_passwords_enc", {})
                if rdp_enc:
                    for host, enc in rdp_enc.items():
                        pw_plain = _dpapi_unprotect(enc)
                        if pw_plain:
                            self._rdp_passwords[host] = base64.b64encode(
                                pw_plain.encode("utf-8")).decode("ascii")

                # Design Accent Color laden und UI Button checken
                self.accent_color_pref = d.get("accent_color", C["accent"])
                for h, b in self.color_group:
                    b.setChecked(h == self.accent_color_pref)

                saved_home_order = d.get("home_module_order", [])
                if isinstance(saved_home_order, list):
                    self._home_module_order = [key for key in saved_home_order if isinstance(key, str)]
                saved_home_visibility = d.get("home_module_visibility", {})
                if isinstance(saved_home_visibility, dict):
                    self._home_module_visibility.update(
                        {key: bool(value) for key, value in saved_home_visibility.items() if isinstance(key, str)}
                    )
                self._apply_home_modules()

                # Server IP + Port laden und anwenden
                saved_ip = d.get("target_ip", "")
                saved_port = d.get("target_port", TARGET_PORT)
                if saved_ip:
                    self.entry_target_ip.setText(saved_ip)
                self.entry_target_port.setText(str(saved_port))
                if saved_ip:
                    self._apply_server_settings(save=False)

                # RDP Auflösung
                saved_res = d.get("rdp_resolution", None)
                if saved_res:
                    for i in range(self.cmb_rdp_res.count()):
                        if self.cmb_rdp_res.itemData(i) == tuple(saved_res):
                            self.cmb_rdp_res.setCurrentIndex(i)
                            break
                self.chk_rdp_fullscreen.setChecked(d.get("rdp_fullscreen", False))
                self.chk_rdp_multimon.setChecked(d.get("rdp_multimon", False))
                self.chk_rdp_clipboard.setChecked(d.get("rdp_clipboard", False))
                self.chk_rdp_drives.setChecked(d.get("rdp_drives", False))
                self.chk_rdp_windows_hello.setChecked(d.get("rdp_windows_hello", False))
                self.chk_rdp_webauthn.setChecked(d.get("rdp_webauthn", False))
                self.btn_login.setEnabled(bool(TARGET_IP) and (self.upsnap is None))

                self._split_excludes = d.get("split_excludes", [])
                self._schedule_enable = d.get("schedule_enable", False)
                self._schedule_connect = d.get("schedule_connect", "")
                self._schedule_disconnect = d.get("schedule_disconnect", "")
                self._bw_threshold_mb = int(d.get("bw_threshold_mb", 0) or 0)
                self._http_check_url = d.get("http_check_url", "")
                self.chk_schedule.setChecked(self._schedule_enable)
                self.entry_sched_connect.setText(self._schedule_connect)
                self.entry_sched_disconnect.setText(self._schedule_disconnect)
                self.entry_bw.setText(str(self._bw_threshold_mb or ""))
                self.entry_http.setText(self._http_check_url)
                self.split_text.setPlainText("\n".join(self._split_excludes))

                # Auto-Connect beim Start
                _auto_connect = d.get("auto_connect", False) and bool(self.configs)

        except Exception:
            _auto_connect = False
        finally:
            self._loading = False

        # Bereits laufenden Tunnel erkennen und UI synchronisieren
        self._refresh_rdp_creds_ui()
        if self._detect_external_tunnel():
            _auto_connect = False

        # Polling für nachträglich extern gestartete / gestoppte Tunnel
        self._external_tunnel_timer.start()

        if _auto_connect:
            QTimer.singleShot(800, self._on_connect)

    def _detect_external_tunnel(self) -> bool:
        """Periodisch prüfen, ob ein Tunnel extern gestartet/gestoppt wurde.

        • Wenn wir NICHT verbunden sind, aber ein Tunnel läuft → UI auf 'verbunden' setzen.
        • Wenn wir verbunden sind, aber der aktive Tunnel nicht mehr läuft
          (und der Watchdog das nicht abdeckt, z.B. weil auto-reconnect aus ist)
          → UI auf 'getrennt' setzen.
        Gibt True zurück, wenn ein aktiver Tunnel erkannt/übernommen wurde.
        """
        if self.vpn_connected:
            # --- Fall: Wir denken wir sind verbunden, aber extern wurde getrennt ---
            if self.active_config:
                tn = extract_tunnel_name(self.active_config)
                if _service_state(tn) != "RUNNING":
                    # Nur eingreifen wenn der Watchdog NICHT läuft (sonst
                    # kümmert sich _watchdog_tick um den Reconnect)
                    if not self._watchdog_timer.isActive():
                        log(f"Extern getrennt erkannt: {tn}", "warning")
                        self._disconnected()
            return True

        # --- Fall: Wir sind getrennt, aber vielleicht läuft ein externer Tunnel ---
        for idx, (name, path) in enumerate(self.configs):
            tn = extract_tunnel_name(path)
            if _service_state(tn) == "RUNNING":
                global _active_config
                log(f"Aktiven/externen Tunnel erkannt: {tn}")
                self.active_config = path
                _active_config = path
                self.vpn_connected = True
                self.config_listbox.setCurrentRow(idx)
                self.btn_connect.setEnabled(False)
                self.btn_disconnect.setEnabled(True)
                self.btn_cancel.hide()
                self._set_status("Verbunden", C["green"])

                self._reconnect_retries = 0
                self._connect_time = time.time()
                self._session_config_name = name
                self._session_start_time = self._connect_time
                self.duration_label.setText("00:00:00")
                self.duration_label.setStyleSheet(f"color: {C['green']};")
                self._duration_timer.start()

                self.ping_label.setText("...")
                self.ping_label.setStyleSheet(f"color: {C['dim']};")
                self._ping_timer.start()

                # Watchdog starten falls auto-reconnect aktiviert
                if self.chk_auto_reconnect.isChecked():
                    self._watchdog_timer.start()

                self.transfer_label.setText("↓ 0 B  ↑ 0 B")
                self.transfer_label.setStyleSheet(f"color: {C['fg']};")
                self._transfer_timer.start()
                self._transfer_tick()

                self.btn_browser.setEnabled(bool(TARGET_IP))

                threading.Thread(target=self._fetch_vpn_ip, args=(tn,), daemon=True).start()

                if hasattr(self, '_tray') and self._tray:
                    self._tray.setToolTip(f"VPN Connect - Verbunden ({tn})")
                    self._tray_act_toggle.setText("Trennen")
                    self._tray_act_toggle.setVisible(True)
                    self.tray_connect_menu.menuAction().setVisible(False)

                self._notify("VPN verbunden", f"{name} – erkannt.")
                QTimer.singleShot(500, lambda: self.sig.auto_login_signal.emit())
                self._update_window_title(tn)
                self._apply_split_routes()
                return True
        return False

    def _on_bw_changed(self):
        try:
            v = int(self.entry_bw.text().strip() or 0)
            self._bw_threshold_mb = max(0, v)
        except ValueError:
            self._bw_threshold_mb = 0
        self._schedule_save()

    def _on_http_changed(self):
        self._http_check_url = self.entry_http.text().strip()
        self._schedule_save()

    def _on_split_changed(self):
        txt = self.split_text.toPlainText().strip()
        self._split_excludes = [line.strip() for line in txt.splitlines() if line.strip()]
        self._schedule_save()

    def _apply_split_routes(self):
        self._remove_split_routes()
        nets = _parse_networks(self._split_excludes)
        if not nets:
            return
        gw = _default_gateway()
        if not gw:
            log("Split-Tunnel: Kein Default-Gateway gefunden.", "warning")
            return
        for net in nets:
            if net.version != 4:
                continue
            try:
                _run_silent(["route", "add", str(net.network_address),
                             "mask", str(net.netmask), gw],
                            capture_output=True, text=True, timeout=5)
                self._routes_added.append(str(net))
                log(f"Split-Tunnel Route gesetzt: {net} -> {gw}")
            except Exception as e:
                log(f"Split-Tunnel Route fehlgeschlagen ({net}): {e}", "warning")

    def _remove_split_routes(self):
        if not self._routes_added:
            return
        for net in self._routes_added:
            try:
                base_ip = net.split("/")[0]
                _run_silent(["route", "delete", base_ip],
                            capture_output=True, text=True, timeout=5)
                log(f"Split-Tunnel Route entfernt: {base_ip} (von {net})")
            except Exception as e:
                log(f"Fehler beim Entfernen der Route {net}: {e}", "warning")
        self._routes_added.clear()

    def _apply_server_settings(self, save: bool = True):
        """IP + Port aus den Feldern übernehmen und global setzen."""
        global TARGET_IP, TARGET_PORT
        ip = self.entry_target_ip.text().strip()
        port_txt = self.entry_target_port.text().strip()
        if not ip:
            QMessageBox.warning(self, "Server", "IP / Hostname darf nicht leer sein.")
            self.entry_target_ip.setText(self._last_target_ip)
            return
        try:
            port = int(port_txt) if port_txt else TARGET_PORT
        except ValueError:
            QMessageBox.warning(self, "Server", "Port ist ungültig.")
            self.entry_target_port.setText(str(self._last_target_port))
            return
        if not (1 <= port <= 65535):
            QMessageBox.warning(self, "Server", "Port muss zwischen 1 und 65535 liegen.")
            self.entry_target_port.setText(str(self._last_target_port))
            return
        TARGET_IP = ip
        TARGET_PORT = port
        self._last_target_ip = ip
        self._last_target_port = port
        # Browser-Button nur aktiv wenn IP gesetzt und verbunden
        if hasattr(self, 'btn_browser'):
            self.btn_browser.setEnabled(
                self.vpn_connected and bool(TARGET_IP))
        if hasattr(self, 'btn_login'):
            self.btn_login.setEnabled(bool(TARGET_IP) or (self.upsnap is not None))
        self._refresh_home_dashboard()
        if save:
            self._save_settings()

    # ── Auto-Refresh ───────────────────────────────────────────────────────

    def _start_auto_refresh(self):
        self._auto_refresh_timer.start()

    def _stop_auto_refresh(self):
        self._auto_refresh_timer.stop()

    def _auto_refresh_tick(self):
        if not self.upsnap:
            return
        if self._refresh_in_progress:
            return                              # vorherigen Aufruf abwarten
        self._refresh_in_progress = True

        def work():
            try:
                devs = self.upsnap.get_devices()
                if devs is not None:
                    # Erfolg – Geräteliste aktualisieren
                    self.sig.show_devices_signal.emit(devs)
                elif self.upsnap._last_status in (401, 403):
                    # Token abgelaufen → automatisch neu anmelden
                    log("UpSnap Token abgelaufen – erneuere...", "warning")
                    if self.upsnap.reauth():
                        devs2 = self.upsnap.get_devices()
                        if devs2 is not None:
                            self.sig.show_devices_signal.emit(devs2)
                # devs is None ohne 401 = Netzwerkfehler → Display unverändert lassen
            except Exception:
                pass
            finally:
                self._refresh_in_progress = False

        threading.Thread(target=work, daemon=True).start()

    # ── UpSnap Login ───────────────────────────────────────────────────────

    def _on_upsnap_login(self, show_dialog: bool = True):
        # Wenn bereits angemeldet -> Abmelden
        if self.upsnap is not None:
            self._on_logout()
            return

        if not TARGET_IP:
            if show_dialog:
                reply = QMessageBox.question(
                    self, "UpSnap Server fehlt",
                    "Es ist noch keine Server-IP für UpSnap konfiguriert.\n\n"
                    "Jetzt zu den Netzwerkeinstellungen wechseln?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
                )
                if reply == QMessageBox.StandardButton.Yes:
                    self._switch_page(2, settings_tab=0)
                    self.entry_target_ip.setFocus()
            else:
                log("UpSnap Auto-Login uebersprungen: kein Server / Ziel gesetzt.", "warning")
            return

        if show_dialog and not self._show_upsnap_login_dialog():
            return

        u = self.entry_user.text().strip()
        p = self.entry_pass.text().strip()
        if not u or not p:
            if show_dialog:
                QMessageBox.information(self, "UpSnap", "E-Mail und Passwort eingeben.")
            return

        self._login_upsnap(u, p)

    def _show_upsnap_login_dialog(self) -> bool:
        dlg = QDialog(self)
        dlg.setWindowTitle("UpSnap anmelden")
        dlg.setMinimumWidth(420)
        dlg.setStyleSheet(f"QDialog {{ background-color: {C['card']}; }}")

        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        title = QLabel("UpSnap Login")
        title.setFont(QFont("Segoe UI Variable Text", 12, QFont.Weight.DemiBold))
        title.setStyleSheet(f"color: {C['fg']};")
        layout.addWidget(title)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setFormAlignment(Qt.AlignmentFlag.AlignTop)
        form.setSpacing(10)

        user_edit = QLineEdit(self.entry_user.text().strip())
        user_edit.setPlaceholderText("E-Mail-Adresse")
        pass_edit = QLineEdit(self.entry_pass.text())
        pass_edit.setPlaceholderText("Passwort")
        pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        user_edit.returnPressed.connect(lambda: pass_edit.setFocus())
        pass_edit.returnPressed.connect(dlg.accept)
        form.addRow("E-Mail", user_edit)
        form.addRow("Passwort", pass_edit)
        layout.addLayout(form)

        remember = ToggleSwitch("Zugangsdaten merken")
        remember.setChecked(self._remember_upsnap_credentials)
        layout.addWidget(remember)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Anmelden")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Abbrechen")
        buttons.button(QDialogButtonBox.StandardButton.Ok).setStyleSheet(
            f"background: {C['accent']}; color: #000; border-radius: 6px; padding: 7px 14px;")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setStyleSheet(
            f"background: {C['surface']}; color: {C['fg']}; border-radius: 6px; padding: 7px 14px;")
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return False

        self.entry_user.setText(user_edit.text().strip())
        self.entry_pass.setText(pass_edit.text())
        self._remember_upsnap_credentials = remember.isChecked()
        self._schedule_save()
        return True

    def _login_upsnap(self, user: str, password: str):
        self.btn_login.setEnabled(False)
        self.upsnap_auth_label.setText("Melde an...")
        self.upsnap_auth_label.setStyleSheet(f"color: {C['yellow']}; font-size: 9pt; font-weight: 600;")

        def work():
            try:
                c = UpSnapClient(f"http://{TARGET_IP}:{TARGET_PORT}", user, password)
                if c.token:
                    self.upsnap = c
                    devs = c.get_devices()
                    self.sig.show_devices_signal.emit(devs if devs is not None else [])
                    self.sig.logged_in_signal.emit()
                    # Credentials speichern (muss im Main-Thread)
                    QTimer.singleShot(0, self._save_settings)
                    QTimer.singleShot(0, self._start_auto_refresh)
                else:
                    self.sig.enable_login_signal.emit()
            except Exception as e:
                log(f"UpSnap Login Fehler: {e}", "error")
                self.sig.enable_login_signal.emit()
        threading.Thread(target=work, daemon=True).start()

    def _mark_upsnap_logged_out(self):
        self.upsnap_auth_label.setText("Nicht angemeldet")
        self.upsnap_auth_label.setStyleSheet(
            f"background-color: {C['surface']}; color: {C['dim']}; "
            f"border: 1px solid {C['border']}; border-radius: 10px; "
            f"padding: 3px 10px; font-size: 8pt; font-weight: 600;"
        )
        if hasattr(self, "btn_refresh_devices"):
            self.btn_refresh_devices.hide()
        if hasattr(self, "upsnap_filter_bar"):
            self.upsnap_filter_bar.hide()
        self._refresh_home_dashboard()

    def _on_logged_in(self):
        """UI nach erfolgreichem Login umschalten."""
        self.btn_login.setText("Abmelden")
        _style_btn(self.btn_login, C["surface"], C["fg"], C["surface_h"])
        self.btn_login.setEnabled(True)
        self.upsnap_auth_label.setText("Angemeldet")
        self.upsnap_auth_label.setStyleSheet(
            f"background-color: {_hex_rgba(C['green'], 0.16)}; color: {C['green']}; "
            f"border: 1px solid {_hex_rgba(C['green'], 0.45)}; border-radius: 10px; "
            f"padding: 3px 10px; font-size: 8pt; font-weight: 700;"
        )
        if hasattr(self, "btn_refresh_devices"):
            self.btn_refresh_devices.show()
        if hasattr(self, "upsnap_filter_bar"):
            self.upsnap_filter_bar.show()
        self._refresh_home_dashboard()

    def _on_logout(self):
        """Abmelden und UI zurücksetzen."""
        self.upsnap = None
        self._last_devices = []
        self._stop_auto_refresh()
        self._devices_hash = ""
        self._refresh_in_progress = False

        # Geräte-Widgets entfernen
        for w in self._device_widgets:
            w.setParent(None)
            w.deleteLater()
        self._device_widgets.clear()
        self.upsnap_hint.show()
        self.device_info_label.hide()

        # UI zurücksetzen
        self.btn_login.setText("Anmelden")
        _style_btn(self.btn_login, C["accent"], "#061014", C["accent_h"])
        self.btn_login.setEnabled(bool(TARGET_IP))
        self._mark_upsnap_logged_out()
        log("UpSnap abgemeldet.")
        self._refresh_home_dashboard()

    # ── Device-Anzeige ─────────────────────────────────────────────────────

    def _copy_device_ip(self, ip: str, lbl: QLabel):
        if not ip or ip == "?":
            return
        QApplication.clipboard().setText(ip)
        lbl.setText(f"{ip} · Kopiert")
        QTimer.singleShot(1200, lambda: lbl.setText(ip) if lbl else None)

    def _show_devices(self, devices: List[dict]):
        self._last_devices = devices
        q_filter = self.entry_device_search.text().strip().lower() if hasattr(self, "entry_device_search") else ""
        # Smart-Refresh: Hash berechnen (inkl. Filter-Status)
        hash_data = [(d.get("id", ""), d.get("name", ""), d.get("ip", ""),
                       d.get("status", "")) for d in devices]
        new_hash = hashlib.md5(
            json.dumps([hash_data, self._device_filter_mode, q_filter, self._favorites], sort_keys=True).encode()
        ).hexdigest()

        # Rebuild unterdrücken wenn aktive Operationen laufen
        if self._active_ops:
            self._update_device_info(devices)
            return

        # Kein Rebuild wenn sich nichts geändert hat
        if new_hash == self._devices_hash:
            self._update_device_info(devices)
            return

        self._devices_hash = new_hash

        # Alte Widgets entfernen
        for w in self._device_widgets:
            w.setParent(None)
            w.deleteLater()
        self._device_widgets.clear()
        self.upsnap_hint.hide()
        if hasattr(self, "upsnap_filter_bar") and self.upsnap is not None:
            self.upsnap_filter_bar.show()

        if not devices:
            lbl = QLabel("Keine Geräte in UpSnap gefunden.")
            lbl.setStyleSheet(f"color: {C['dim']}; font-size: 9pt; padding: 12px;")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.device_frame.addWidget(lbl)
            self._device_widgets.append(lbl)
            self.btn_login.setEnabled(True)
            self._update_device_info(devices)
            return

        # Filter anwenden
        filtered = []
        for dev in devices:
            did = dev.get("id", "")
            name = str(dev.get("name", ""))
            ip = str(dev.get("ip", ""))
            online = dev.get("status") == "online"
            if self._device_filter_mode == "online" and not online:
                continue
            if self._device_filter_mode == "fav" and did not in self._favorites:
                continue
            if q_filter and (q_filter not in name.lower() and q_filter not in ip.lower()):
                continue
            filtered.append(dev)

        if not filtered:
            lbl = QLabel("Keine passenden Geräte für den aktuellen Filter.")
            lbl.setStyleSheet(f"color: {C['dim']}; font-size: 9pt; padding: 12px;")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.device_frame.addWidget(lbl)
            self._device_widgets.append(lbl)
            self.btn_login.setEnabled(True)
            self._update_device_info(devices)
            return

        # Favoriten zuerst, dann Online, dann Name
        def _sort_key(dev):
            return (
                0 if dev.get("id", "") in self._favorites else 1,
                0 if dev.get("status") == "online" else 1,
                str(dev.get("name", "")).lower(),
            )
        devices_sorted = sorted(filtered, key=_sort_key)

        _btn_qss = f"""
            QPushButton {{
                background: {C['card']}; color: {C['fg']};
                border: 1px solid {C['border']}; border-radius: 6px;
                padding: 5px 12px; min-height: 22px; font-size: 8.5pt; font-weight: 600;
            }}
            QPushButton:hover {{
                background: {C['surface_h']}; border: 1px solid {C['border_l']};
            }}
            QPushButton:pressed {{ background: {C['surface']}; }}
            QPushButton:disabled {{
                background: {C['surface']}; color: rgba(148,163,184,0.35);
                border: 1px solid {C['border']};
            }}
        """

        _accent_btn_qss = f"""
            QPushButton {{
                background: {_hex_rgba(C['accent'], 0.18)}; color: {C['accent']};
                border: 1px solid {_hex_rgba(C['accent'], 0.50)}; border-radius: 6px;
                padding: 5px 14px; min-height: 22px; font-size: 8.5pt; font-weight: 700;
            }}
            QPushButton:hover {{
                background: {C['accent']}; color: #061014; border: 1px solid {C['accent']};
            }}
            QPushButton:disabled {{
                background: {C['surface']}; color: rgba(148,163,184,0.35);
                border: 1px solid {C['border']};
            }}
        """

        for d in devices_sorted:
            row = QFrame()
            row.setObjectName("deviceRow")
            row.setStyleSheet(f"""
                QFrame#deviceRow {{
                    background-color: {C['surface']};
                    border: 1px solid {C['border']};
                    border-radius: 9px;
                }}
                QFrame#deviceRow:hover {{
                    background-color: {C['surface_h']};
                    border: 1px solid {C['border_l']};
                }}
            """)
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(14, 9, 12, 9)
            row_layout.setSpacing(10)

            name   = d.get("name", "?")
            ip     = d.get("ip", "?")
            online = d.get("status") == "online"
            dot_c  = C["green"] if online else C["dim"]

            dot = DotWidget(dot_c, 9, pulsing=online)
            row_layout.addWidget(dot)

            info_col = QVBoxLayout()
            info_col.setSpacing(1)
            name_lbl = QLabel(name)
            name_lbl.setStyleSheet(f"color: {C['fg']}; font-size: 9.5pt; font-weight: 700;")
            info_col.addWidget(name_lbl)

            ip_lbl = QLabel(ip)
            ip_lbl.setCursor(Qt.CursorShape.PointingHandCursor)
            ip_lbl.setToolTip("Klicken, um IP zu kopieren")
            ip_lbl.setFont(make_font("Cascadia Code", 8.5))
            ip_lbl.setStyleSheet(f"color: {C['dim']};")
            ip_lbl.mousePressEvent = lambda ev, x=ip, l=ip_lbl: self._copy_device_ip(x, l)
            info_col.addWidget(ip_lbl)
            row_layout.addLayout(info_col)

            row_layout.addStretch()

            # Status-Pill
            init_txt = "Online" if online else "Offline"
            init_col = C["green"] if online else C["dim"]
            status_lbl = QLabel(init_txt)
            status_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            status_lbl.setMinimumWidth(86)
            status_lbl.setStyleSheet(
                f"color: {init_col}; background-color: {_hex_rgba(init_col, 0.12)}; "
                f"border-radius: 10px; padding: 3px 10px; font-size: 8pt; font-weight: 700;"
            )
            row_layout.addWidget(status_lbl)

            # Buttons
            did, dip, dn = d.get("id", ""), ip, name
            btn_refs: List[QPushButton] = []

            # Favoriten-Stern
            is_fav = did in self._favorites
            star_col = C["yellow"] if is_fav else C["dim"]
            star_btn = QPushButton("★" if is_fav else "☆")
            star_btn.setCursor(Qt.CursorShape.PointingHandCursor)
            star_btn.setStyleSheet(f"""
                QPushButton {{
                    background: transparent; color: {star_col};
                    border: none; font-size: 13pt; padding: 0 6px; min-height: 22px;
                }}
                QPushButton:hover {{ color: {C['yellow']}; }}
            """)
            star_btn.setToolTip("Favorit umschalten")
            star_btn.clicked.connect(
                lambda checked, x=did, b=star_btn: self._toggle_favorite(x, b))
            row_layout.addWidget(star_btn)

            if online:
                b = QPushButton("RDP verbinden")
                b.setCursor(Qt.CursorShape.PointingHandCursor)
                b.setIcon(_vec_icon("monitor", C["accent"], 14))
                b.setIconSize(QSize(14, 14))
                b.setStyleSheet(_accent_btn_qss)
                b.clicked.connect(
                    lambda checked, x=dip, n=dn, bl=btn_refs, sl=status_lbl:
                    self._on_rdp_with_user(x, n, bl, sl))
                row_layout.addWidget(b)
                btn_refs.append(b)
            else:
                b1 = QPushButton("Wecken")
                b1.setCursor(Qt.CursorShape.PointingHandCursor)
                b1.setStyleSheet(_btn_qss)
                b1.clicked.connect(
                    lambda checked, x=did, n=dn, bl=btn_refs, sl=status_lbl:
                    self._on_wake(x, n, bl, sl))
                row_layout.addWidget(b1)

                b2 = QPushButton("Wecken && RDP")
                b2.setCursor(Qt.CursorShape.PointingHandCursor)
                b2.setStyleSheet(_accent_btn_qss)
                b2.clicked.connect(
                    lambda checked, x=did, y=dip, n=dn, bl=btn_refs, sl=status_lbl:
                    self._on_wake_rdp(x, y, n, bl, sl))
                row_layout.addWidget(b2)

                btn_refs += [b1, b2]

            if not online and ip and ip != "?":
                self._check_local_online(ip, status_lbl)

            self.device_frame.addWidget(row)
            self._device_widgets.append(row)

        self.btn_login.setEnabled(True)
        self._update_device_info(devices)

    def _update_device_info(self, devices: List[dict]):
        """Geräte-Count und Zeitstempel aktualisieren."""
        total = len(devices)
        online = sum(1 for d in devices if d.get("status") == "online")
        ts = time.strftime("%H:%M:%S")
        self.device_info_label.setText(
            f"{total} Geräte ({online} online)  •  Aktualisiert: {ts}")
        self.device_info_label.show()

    # ── Device-Status Hilfsfunktionen ──────────────────────────────────────

    @staticmethod
    def _set_device_status(status_lbl: QLabel, text: str, color: str):
        """Thread-safe Status-Update (Slot + direkt aufrufbar)."""
        try:
            status_lbl.setText(text)
            status_lbl.setStyleSheet(
                f"color: {color}; background-color: {_hex_rgba(color, 0.12)}; "
                f"border-radius: 10px; padding: 3px 10px; font-size: 8pt; font-weight: 700;"
            )
        except RuntimeError:
            pass

    @staticmethod
    def _set_btns(btn_refs: list, enabled: bool):
        for b in btn_refs:
            try:
                b.setEnabled(enabled)
            except RuntimeError:
                pass

    def _check_local_online(self, ip: str, status_lbl: QLabel):
        """Fallback: lokales Ping + TCP-Probe, falls UpSnap 'offline' meldet."""
        if not ip or ip in self._local_ping_tasks:
            return
        self._local_ping_tasks.add(ip)

        def work():
            try:
                r = _run_silent(
                    ["ping", "-n", "1", "-w", "800", ip],
                    capture_output=True, text=True, timeout=2)
                if r.returncode == 0:
                    self.sig.device_status_signal.emit(
                        status_lbl, "Online (Ping)", C["green"])
                    return
                # TCP Fallback auf gängige Ports
                for port in (3389, 22, 80):
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(1.0)
                        s.connect((ip, port))
                        s.close()
                        self.sig.device_status_signal.emit(
                            status_lbl, f"Online (tcp {port})", C["green"])
                        return
                    except Exception:
                        continue
            except Exception:
                pass
            finally:
                self._local_ping_tasks.discard(ip)

        threading.Thread(target=work, daemon=True).start()

    # ── Device-Actions ─────────────────────────────────────────────────────

    def _on_wake(self, did: str, name: str,
                 btn_refs: list, status_lbl: QLabel):
        if not self.upsnap:
            return
        self._active_ops.add(did)
        self._set_btns(btn_refs, False)
        self._set_device_status(status_lbl, "WoL senden...", C["yellow"])
        log(f"WoL -> '{name}'")

        def work():
            try:
                self.upsnap.wake(did)
                self.sig.device_status_signal.emit(status_lbl, "Einschalten...", C["orange"])
                self._notify("Wake-on-LAN", f"'{name}' wird aufgeweckt...")
                time.sleep(3)
                self.sig.device_status_signal.emit(status_lbl, "Offline", C["dim"])
                self.sig.btns_state_signal.emit(btn_refs, True)
            finally:
                self._active_ops.discard(did)
        threading.Thread(target=work, daemon=True).start()

    def _on_rdp_with_user(self, ip: str, name: str,
                           btn_refs: list = None, status_lbl: QLabel = None):
        """RDP mit optionalem Benutzernamen- und Passwort-Dialog."""
        user, pw = self._ask_rdp_credentials(name)
        self._on_rdp(ip, name, btn_refs, status_lbl, username=user, password=pw)

    def _rdp_redirections_requested(self) -> bool:
        checks = (
            "chk_rdp_clipboard",
            "chk_rdp_drives",
            "chk_rdp_windows_hello",
            "chk_rdp_webauthn",
        )
        return any(
            hasattr(self, attr) and getattr(self, attr).isChecked()
            for attr in checks
        )

    def _build_mstsc_args(self, ip: str) -> List[str]:
        args = [_resolve_executable("mstsc.exe"), f"/v:{ip}"]
        if hasattr(self, 'chk_rdp_fullscreen') and self.chk_rdp_fullscreen.isChecked():
            args.append("/f")
        else:
            res = self.cmb_rdp_res.currentData() if hasattr(self, "cmb_rdp_res") else None
            if res:
                w, h = res
                args.extend([f"/w:{w}", f"/h:{h}"])
        if hasattr(self, 'chk_rdp_multimon') and self.chk_rdp_multimon.isChecked():
            args.append("/multimon")
        return args

    def _write_rdp_file(self, rdp_path: str, ip: str, username: Optional[str],
                        password: Optional[str]) -> None:
        with open(rdp_path, "w", encoding="utf-8") as f:
            f.write(f"full address:s:{ip}\n")
            f.write(f"prompt for credentials:i:{'0' if (username and password) else '1'}\n")
            f.write("promptcredentialonce:i:1\n")
            f.write("enablecredsspsupport:i:1\n")
            f.write("authentication level:i:0\n")

            if hasattr(self, 'chk_rdp_fullscreen') and self.chk_rdp_fullscreen.isChecked():
                f.write("screen mode id:i:2\n")
            else:
                f.write("screen mode id:i:1\n")
                res = self.cmb_rdp_res.currentData() if hasattr(self, "cmb_rdp_res") else None
                if res:
                    w, h = res
                    f.write(f"desktopwidth:i:{w}\n")
                    f.write(f"desktopheight:i:{h}\n")

            if hasattr(self, 'chk_rdp_multimon') and self.chk_rdp_multimon.isChecked():
                f.write("use multimon:i:1\n")

            f.write("session bpp:i:32\n")
            f.write(f"redirectclipboard:i:{1 if self.chk_rdp_clipboard.isChecked() else 0}\n")
            f.write(f"drivestoredirect:s:{'*' if self.chk_rdp_drives.isChecked() else ''}\n")
            f.write(f"redirectsmartcards:i:{1 if self.chk_rdp_windows_hello.isChecked() else 0}\n")
            f.write(f"redirectwebauthn:i:{1 if self.chk_rdp_webauthn.isChecked() else 0}\n")
            f.write("redirectprinters:i:0\n")
            f.write("redirectcomports:i:0\n")
            f.write("redirectlocation:i:0\n")
            f.write("audiocapturemode:i:0\n")
            f.write("camerastoredirect:s:\n")
            f.write("devicestoredirect:s:\n")
            f.write("usbdevicestoredirect:s:\n")
            if username:
                f.write(f"username:s:{username}\n")

    def _on_rdp(self, ip: str, name: str,
                btn_refs: list = None, status_lbl: QLabel = None,
                username: Optional[str] = None, password: Optional[str] = None):
        log(f"RDP -> '{name}' ({ip})")
        if btn_refs:
            self._set_btns(btn_refs, False)
        if status_lbl:
            self._set_device_status(status_lbl, "RDP starten...", C["cyan"])
        creds_added = False
        try:
            # Eingaben prüfen: Ziel kommt aus der UpSnap-API (Fremddaten) und landet in
            # mstsc-Argumenten und der .rdp-Datei → keine Zeilenumbrüche/Sonderfälle zulassen.
            if not _is_valid_rdp_target(ip):
                raise ValueError(f"ungültiges RDP-Ziel '{ip}'")
            if username and re.search(r"[\x00-\x1f]", username):
                raise ValueError("ungültiger Benutzername")

            # Credentials im Windows-Tresor hinterlegen (ermöglicht automatisches Login).
            # Bevorzugt per API – so steht das Passwort nicht in der Prozess-Kommandozeile.
            if username and password:
                if _cred_write(ip, username, password):
                    log(f"RDP: Credentials für {ip} hinterlegt.")
                    creds_added = True
                else:
                    try:
                        _run_silent(
                            ["cmdkey", f"/add:{ip}", f"/user:{username}", f"/pass:{password}"],
                            capture_output=True, timeout=10)
                        log(f"RDP: Credentials für {ip} hinterlegt (cmdkey).")
                        creds_added = True
                    except Exception as e:
                        log(f"cmdkey Fehler: {e}", "warning")

            rdp_path = None
            # Flags: DETACHED_PROCESS entkoppelt mstsc komplett vom Hauptprozess,
            # CREATE_NO_WINDOW verhindert ein Konsolen-Fenster.  close_fds=True
            # schliesst geerbte Handles – so kann mstsc das Hauptprogramm nicht
            # "mitreissen" oder zum Absturz bringen.
            _rdp_flags = CREATE_NO_WINDOW | 0x00000008   # 0x08 = DETACHED_PROCESS

            if self._rdp_redirections_requested():
                rdp_path = os.path.join(
                    _secure_work_dir(),
                    f"_vpn_{_safe_rdp_filename(name)}.rdp")
                self._write_rdp_file(rdp_path, ip, username, password)
                subprocess.Popen([_resolve_executable("mstsc.exe"), rdp_path],
                                 creationflags=_rdp_flags, close_fds=True)
                log(f"RDP gestartet: {rdp_path}")
            else:
                args = self._build_mstsc_args(ip)
                subprocess.Popen(args,
                                 creationflags=_rdp_flags, close_fds=True)
                log(f"RDP gestartet: {' '.join(args)}")
            if status_lbl:
                QTimer.singleShot(2000, lambda: self.sig.device_status_signal.emit(
                    status_lbl, "Online", C["green"]))

            def _del():
                if rdp_path:
                    time.sleep(8)
                    try:
                        os.remove(rdp_path)
                        log(f"Temp-RDP gelöscht: {rdp_path}")
                    except OSError:
                        pass
                # cmdkey-Eintrag nach 10s wieder entfernen
                if creds_added:
                    time.sleep(2)
                    _cred_remove(ip)
                    log(f"RDP: Credentials für {ip} entfernt.")
            threading.Thread(target=_del, daemon=True).start()
        except Exception as e:
            log(f"RDP Fehler: {e}", "error")
            if creds_added:
                _cred_remove(ip)
        finally:
            if btn_refs:
                QTimer.singleShot(3000, lambda: self.sig.btns_state_signal.emit(btn_refs, True))

    def _on_wake_rdp(self, did: str, ip: str, name: str,
                     btn_refs: list, status_lbl: QLabel):
        if not self.upsnap:
            return
        # Credentials im Main-Thread abfragen (vor dem Hintergrund-Thread)
        user, pw = self._ask_rdp_credentials(name)
        self._active_ops.add(did)
        self._set_btns(btn_refs, False)
        self._set_device_status(status_lbl, "WoL senden...", C["yellow"])
        log(f"WoL + RDP -> '{name}'")

        def work():
            try:
                self.upsnap.wake(did)
                self.sig.device_status_signal.emit(status_lbl, "Einschalten...", C["orange"])
                log(f"Warte auf '{name}' (max 120s)...")
                t0 = time.time()
                reachable = False
                while time.time() - t0 < 120:
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(3)
                        s.connect((ip, 3389))
                        s.close()
                        reachable = True
                        break
                    except (OSError, socket.error):
                        pass
                    elapsed = int(time.time() - t0)
                    self.sig.device_status_signal.emit(
                        status_lbl, f"Warte {elapsed}s...", C["orange"])
                    log(f"  Warte... ({elapsed}s)")
                    time.sleep(2)

                if reachable:
                    log(f"'{name}' bereit!")
                    self.sig.device_status_signal.emit(status_lbl, "Online", C["green"])
                    time.sleep(3)
                    self.sig.trigger_rdp_signal.emit(ip, name, btn_refs, status_lbl,
                                                     user or "", pw or "")
                    return

                log(f"'{name}' nicht erreichbar.", "warning")
                self.sig.device_status_signal.emit(status_lbl, "Timeout", C["red"])
                self.sig.btns_state_signal.emit(btn_refs, True)
                self.sig.ask_rdp_signal.emit(ip, name, btn_refs, status_lbl,
                                              user or "", pw or "")
            finally:
                self._active_ops.discard(did)

        threading.Thread(target=work, daemon=True).start()

    def _ask_rdp_anyway(self, ip, name, btn_refs, status_lbl, user="", pw=""):
        reply = QMessageBox.question(
            self, "Timeout",
            f"'{name}' antwortet nicht.\nRDP trotzdem starten?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.Yes:
            self._on_rdp(ip, name, btn_refs, status_lbl,
                         username=user or None, password=pw or None)

    # ── Duration Timer ──────────────────────────────────────────────────────

    def _update_duration(self):
        if self._connect_time <= 0:
            return
        if not self.isVisible() or self.isMinimized():
            return                          # im Tray: keine UI-Arbeit
        elapsed = int(time.time() - self._connect_time)
        h, m, s = elapsed // 3600, (elapsed % 3600) // 60, elapsed % 60
        txt = f"{h:02d}:{m:02d}:{s:02d}"
        if self.duration_label.text() != txt:
            self.duration_label.setText(txt)
        green_css = f"color: {C['green']};"
        if self.duration_label.styleSheet() != green_css:
            self.duration_label.setStyleSheet(green_css)
        if self.vpn_connected and hasattr(self, "sidebar_duration_lbl") \
                and self.sidebar_duration_lbl.text() != txt:
            self.sidebar_duration_lbl.setText(txt)

    # ── Ping ──────────────────────────────────────────────────────────────

    def _ping_tick(self):
        def work():
            try:
                t0 = time.time()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((TARGET_IP, TARGET_PORT))
                s.close()
                ms = int((time.time() - t0) * 1000)
                self.sig.ping_result_signal.emit(f"{ms} ms")

                # Optional: Handshake-Frische prüfen (WireGuard)
                tn = extract_tunnel_name(self.active_config) if self.active_config else None
                if tn:
                    try:
                        r = _run_silent(
                            ["wg", "show", tn, "latest-handshakes"],
                            capture_output=True, text=True, timeout=3)
                        if r.returncode == 0 and r.stdout.strip():
                            # Format: <pubkey>\t<unix_ts>
                            ages = []
                            now = int(time.time())
                            for line in r.stdout.strip().splitlines():
                                parts = line.split("\t")
                                if len(parts) >= 2:
                                    try:
                                        ts = int(parts[1])
                                        age = max(0, now - ts)
                                        ages.append(age)
                                    except ValueError:
                                        pass
                            if ages:
                                min_age = min(ages)
                                if min_age > 180:
                                    log(f"WireGuard Handshake alt ({min_age}s)", "warning")
                    except Exception:
                        pass

                # HTTP-Check
                if self._http_check_url and _is_http_url(self._http_check_url):
                    try:
                        req = request.Request(self._http_check_url, method="GET",
                                              headers={"User-Agent": "VPN-Connect-HTTPCheck"})
                        with request.urlopen(req, timeout=3, context=_SSL_CTX) as resp:
                            if resp.status != 200:
                                log(f"HTTP-Check {self._http_check_url} -> {resp.status}", "warning")
                    except Exception as e:
                        log(f"HTTP-Check fehlgeschlagen: {e}", "warning")
            except Exception:
                self.sig.ping_result_signal.emit("---")
        threading.Thread(target=work, daemon=True).start()

    def _update_ping_label(self, text: str):
        self.ping_label.setText(text)
        if text == "---":
            self.ping_label.setStyleSheet(f"color: {C['red']};")
        else:
            try:
                ms = int(text.replace(" ms", ""))
                if ms < 50:
                    self.ping_label.setStyleSheet(f"color: {C['green']};")
                elif ms < 150:
                    self.ping_label.setStyleSheet(f"color: {C['yellow']};")
                else:
                    self.ping_label.setStyleSheet(f"color: {C['orange']};")
            except ValueError:
                self.ping_label.setStyleSheet(f"color: {C['dim']};")
        self._refresh_home_dashboard()

    # ── Transfer-Stats ─────────────────────────────────────────────────────

    def _transfer_tick(self):
        """VPN-Datentransfer im Hintergrund abfragen."""
        if not self.active_config:
            return
        tn = extract_tunnel_name(self.active_config)

        def work():
            try:
                r = _run_silent(
                    ["wg", "show", tn, "transfer"],
                    capture_output=True, text=True, timeout=5)
                if r.returncode != 0 or not r.stdout.strip():
                    return
                # Format: <peer_pubkey>\t<rx_bytes>\t<tx_bytes>
                total_rx, total_tx = 0, 0
                for line in r.stdout.strip().splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 3:
                        total_rx += int(parts[1])
                        total_tx += int(parts[2])
                text = f"↓ {self._format_bytes(total_rx)}  ↑ {self._format_bytes(total_tx)}"
                self._session_rx = total_rx
                self._session_tx = total_tx
                self.sig.transfer_signal.emit(text)

                if self._bw_threshold_mb > 0 and not self._bw_alerted:
                    if (total_rx + total_tx) >= self._bw_threshold_mb * 1024 * 1024:
                        self._bw_alerted = True
                        self._notify("Bandbreite", f"Session > {self._bw_threshold_mb} MB")
                        log(f"Datenvolumen überschritten: {self._bw_threshold_mb} MB", "warning")
            except Exception:
                pass
        threading.Thread(target=work, daemon=True).start()

    @staticmethod
    def _format_bytes(b: int) -> str:
        """Bytes in lesbare Einheit formatieren."""
        if b < 1024:
            return f"{b} B"
        elif b < 1024 ** 2:
            return f"{b / 1024:.1f} KB"
        elif b < 1024 ** 3:
            return f"{b / 1024 ** 2:.1f} MB"
        else:
            return f"{b / 1024 ** 3:.2f} GB"

    def _update_transfer_label(self, text: str):
        """Transfer-Stats Label aktualisieren (Main-Thread)."""
        self.transfer_label.setText(text)
        self.transfer_label.setStyleSheet(f"color: {C['fg']};")
        self._refresh_home_dashboard()

    # ── Zeitplan ────────────────────────────────────────────────────────────

    def _schedule_tick(self):
        if not self._schedule_enable:
            return
        now = datetime.datetime.now()
        day = now.strftime("%Y-%m-%d")
        if day != self._last_schedule_day:
            self._last_schedule_day = day
            self._did_sched_connect = False
            self._did_sched_disconnect = False

        def _parse(txt: str) -> Optional[datetime.time]:
            try:
                h, m = txt.strip().split(":")
                return datetime.time(int(h), int(m))
            except Exception:
                return None

        t_connect = _parse(self._schedule_connect)
        t_disconnect = _parse(self._schedule_disconnect)
        now_time = now.time().replace(second=0, microsecond=0)

        if t_connect and not self._did_sched_connect and now_time >= t_connect:
            if not self.vpn_connected:
                log("Zeitplan: Auto-Connect", "info")
                self._on_connect()
            self._did_sched_connect = True

        if t_disconnect and not self._did_sched_disconnect and now_time >= t_disconnect:
            if self.vpn_connected:
                log("Zeitplan: Auto-Disconnect", "info")
                self._on_disconnect()
            self._did_sched_disconnect = True

    # ── Auto-Login UpSnap ─────────────────────────────────────────────────

    def _try_auto_login(self):
        """Nach VPN-Connect automatisch bei UpSnap anmelden, wenn Credentials vorhanden."""
        if self.upsnap is not None:
            # Bereits eingeloggt → Timer sicherstellen + sofortigen Refresh auslösen
            if not self._auto_refresh_timer.isActive():
                self._start_auto_refresh()
            self._auto_refresh_tick()
            return
        u = self.entry_user.text().strip()
        p = self.entry_pass.text().strip()
        if u and p and self.vpn_connected:
            log("Auto-Login bei UpSnap...")
            self._on_upsnap_login(show_dialog=False)

    # ── Auto-Reconnect / Watchdog ─────────────────────────────────────────

    def _watchdog_tick(self):
        """Prüft ob der VPN-Tunnel noch läuft."""
        if not self.vpn_connected or not self.active_config:
            return
        tn = extract_tunnel_name(self.active_config)
        state = _service_state(tn)
        if state == "RUNNING":
            self._reconnect_retries = 0
            return
        # Unerwarteter Disconnect
        log("Watchdog: VPN-Verbindung verloren!", "warning")
        self._watchdog_timer.stop()
        self.sig.reconnect_signal.emit()

    def _on_auto_reconnect(self):
        if self._reconnect_retries >= 3:
            log("Auto-Reconnect: Max. Versuche (3) erreicht.", "error")
            self._notify("Auto-Reconnect", "Verbindung konnte nicht wiederhergestellt werden.")
            self._disconnected()
            return
        self._reconnect_retries += 1
        log(f"Auto-Reconnect: Versuch {self._reconnect_retries}/3...")
        self._set_status(f"Reconnect {self._reconnect_retries}/3...", C["orange"])
        self._notify("Auto-Reconnect", f"Verbindung verloren – Versuch {self._reconnect_retries}/3...")
        self._on_connect()

    # ── Benachrichtigungen ────────────────────────────────────────────────

    def _notify(self, title: str, msg: str):
        """Toast-Benachrichtigung via System-Tray."""
        if hasattr(self, '_tray') and self._tray and self._tray.isVisible():
            self._tray.showMessage(title, msg,
                                   QSystemTrayIcon.MessageIcon.Information, 3000)

    def _on_alert(self, title: str, msg: str, level: str = "info"):
        icon = QSystemTrayIcon.MessageIcon.Critical if level == "error" \
               else QSystemTrayIcon.MessageIcon.Warning
        if hasattr(self, '_tray') and self._tray and self._tray.isVisible():
            self._tray.showMessage(title, msg, icon, 4000)
        else:
            # Fallback: Statuslabel einfärben kurz
            self._set_status(title, C["red"] if level == "error" else C["yellow"])

    def _export_support(self):
        """Erstellt ein Support-ZIP mit Log und anonymisierten Settings."""
        try:
            dest_dir = os.path.join(os.path.expanduser("~"), "Desktop")
            os.makedirs(dest_dir, exist_ok=True)
            zip_path = os.path.join(dest_dir, "VPN_Support.zip")

            with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
                if os.path.exists(log_file):
                    z.write(log_file, arcname="vpn_debug.log")
                # Settings anonymisieren
                data = self._read_settings_file()
                for k in ("pw_enc", "pw_b64", "pw", "rdp_passwords", "rdp_passwords_enc",
                          "user", "rdp_users", "target_ip", "http_check_url", "favorites"):
                    if k in data:
                        data[k] = "***"
                z.writestr("vpn_settings_sanitized.json", json.dumps(data, indent=2))
            self._notify("Support-Paket", f"Erstellt: {zip_path}")
            log(f"Support-Paket erstellt: {zip_path}")
        except Exception as e:
            log(f"Support-Paket fehlgeschlagen: {e}", "error")

    # ── VPN-IP ────────────────────────────────────────────────────────────

    def _fetch_vpn_ip(self, tunnel_name: str):
        """VPN-Tunnel-IP im Hintergrund ermitteln."""
        try:
            r = _run_silent(
                ["netsh", "interface", "ip", "show", "address", tunnel_name],
                capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                line = line.strip()
                if "IP-Adresse" in line or "IP Address" in line:
                    ip = line.split(":")[-1].strip()
                    if ip:
                        self.sig.vpn_ip_signal.emit(ip)
                        return
        except Exception:
            pass
        self.sig.vpn_ip_signal.emit("")

    def _update_ip_label(self, ip: str):
        if ip:
            self.vpn_ip_label.setText(ip)
            self.vpn_ip_label.setStyleSheet(f"color: {C['accent']};")
        else:
            self.vpn_ip_label.setText("—")
            self.vpn_ip_label.setStyleSheet(f"color: {C['dim']};")

    def _update_window_title(self, tunnel: Optional[str] = None):
        base = f"VPN Connect  v{APP_VERSION}"
        tn = tunnel or (extract_tunnel_name(self.active_config) if self.active_config else "")
        if tn:
            self.setWindowTitle(f"{base}  ·  {tn}")
        else:
            self.setWindowTitle(base)

    # ── Verbindungshistorie ───────────────────────────────────────────────

    def _add_history_entry(self, config: str, start_ts: float, duration_s: int):
        """Verbindung in den Verlauf eintragen (atomares Schreiben)."""
        entry = {
            "config": config,
            "start": datetime.datetime.fromtimestamp(start_ts).strftime("%d.%m.%Y %H:%M"),
            "duration_s": duration_s,
        }
        try:
            data = self._read_settings_file()
            hist = data.get("history", [])
            hist.insert(0, entry)
            data["history"] = hist[:20]
            self._write_settings_file(data)
            self.sig.history_updated_signal.emit()
        except Exception:
            pass

    def _toggle_history(self):
        if hasattr(self, "nav_stack"):
            if self.nav_stack.currentIndex() == 1:
                self._switch_page(0)
            else:
                self._switch_page(1)

    def _refresh_history_ui(self):
        """History-Liste neu aufbauen."""
        while self.history_list_layout.count():
            w = self.history_list_layout.takeAt(0).widget()
            if w:
                w.deleteLater()
        try:
            hist = self._read_settings_file().get("history", [])
            if not hist:
                lbl = QLabel("Noch keine VPN-Sitzungen aufgezeichnet.")
                lbl.setStyleSheet(f"color: {C['dim']}; font-size: 9pt; padding: 10px 4px;")
                lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
                self.history_list_layout.addWidget(lbl)
                return
            for entry in hist:
                d = entry.get("duration_s", 0)
                h, m, s = d // 3600, (d % 3600) // 60, d % 60
                row = QFrame()
                row.setStyleSheet(f"QFrame {{ background-color: {C['surface']}; border: 1px solid {C['border']}; border-radius: 7px; }}")
                rl = QHBoxLayout(row)
                rl.setContentsMargins(12, 7, 12, 7)
                rl.setSpacing(10)

                cfg_lbl = QLabel(entry.get("config", "?"))
                cfg_lbl.setStyleSheet(f"color: {C['fg']}; font-size: 9pt; font-weight: 600;")
                rl.addWidget(cfg_lbl, 1)

                ts_lbl = QLabel(entry.get("start", "?"))
                ts_lbl.setStyleSheet(f"color: {C['dim']}; font-size: 8.5pt;")
                rl.addWidget(ts_lbl)

                dur_lbl = QLabel(f"{h:02d}:{m:02d}:{s:02d}")
                dur_lbl.setFont(make_font("Cascadia Code", 8.5, QFont.Weight.DemiBold))
                dur_lbl.setStyleSheet(
                    f"color: {C['accent']}; background-color: {_hex_rgba(C['accent'], 0.14)}; "
                    f"border-radius: 8px; padding: 2px 8px;"
                )
                rl.addWidget(dur_lbl)
                self.history_list_layout.addWidget(row)
        except Exception:
            pass

    def _clear_history(self):
        try:
            data = self._read_settings_file()
            data["history"] = []
            self._write_settings_file(data)
            self._refresh_history_ui()
        except Exception:
            pass

    # ── Favoriten ─────────────────────────────────────────────────────────


    def _toggle_favorite(self, device_id: str, star_btn: QPushButton):
        if device_id in self._favorites:
            self._favorites.remove(device_id)
            star_btn.setText("☆")
            star_btn.setStyleSheet(star_btn.styleSheet().replace(
                C["yellow"], C["dim"]).replace(C["orange"], C["dim"]))
        else:
            self._favorites.append(device_id)
            star_btn.setText("★")
            star_btn.setStyleSheet(star_btn.styleSheet().replace(
                C["dim"], C["yellow"]))
        self._save_settings()

        # Sofortige UI-Sortierungsaktualisierung
        if hasattr(self, '_last_devices') and self._last_devices:
            self._devices_hash = ""  # Hash löschen, um Rebuild zu erzwingen
            self._show_devices(self._last_devices)

    # ── RDP-Credentials Dialog ────────────────────────────────────────────

    def _ask_rdp_credentials(self, device_name: str) -> tuple:
        """Dialog zum Eingeben/Bestätigen von Benutzername und Passwort für RDP.
        Gibt (username, password) zurück. Beide können None sein."""
        saved_user = self._rdp_users.get(device_name, "")
        saved_pw_b64 = self._rdp_passwords.get(device_name, "")
        saved_pw = ""
        if saved_pw_b64:
            try:
                saved_pw = base64.b64decode(saved_pw_b64.encode("ascii")).decode("utf-8")
            except Exception:
                saved_pw = ""

        dlg = QDialog(self)
        dlg.setWindowTitle(f"RDP – {device_name}")
        dlg.setStyleSheet(f"QDialog {{ background-color: {C['card']}; }}")
        layout = QFormLayout(dlg)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        user_edit = QLineEdit(saved_user)
        user_edit.setPlaceholderText("domain\\benutzername oder benutzername")
        user_edit.setStyleSheet(f"""
            QLineEdit {{
                background: {C['surface']}; color: {C['fg']};
                border: 1px solid {C['border']}; border-radius: 4px; padding: 5px 8px;
            }}
        """)
        layout.addRow(QLabel("Benutzername:"), user_edit)

        pw_edit = QLineEdit(saved_pw)
        pw_edit.setPlaceholderText("Passwort (optional)")
        pw_edit.setEchoMode(QLineEdit.EchoMode.Password)
        pw_edit.setStyleSheet(user_edit.styleSheet())
        layout.addRow(QLabel("Passwort:"), pw_edit)

        chk_save = ToggleSwitch("Zugangsdaten merken")
        chk_save.setChecked(bool(saved_user or saved_pw))
        layout.addRow("", chk_save)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        btns.button(QDialogButtonBox.StandardButton.Ok).setStyleSheet(
            f"background: {C['accent']}; color: #061014; font-weight: 700; border-radius: 6px; padding: 7px 14px;")
        btns.button(QDialogButtonBox.StandardButton.Cancel).setStyleSheet(
            f"background: {C['surface']}; color: {C['fg']}; border-radius: 6px; padding: 7px 14px;")
        btns.accepted.connect(dlg.accept)
        btns.rejected.connect(dlg.reject)
        layout.addRow(btns)

        if dlg.exec() != QDialog.DialogCode.Accepted:
            return None, None

        user = user_edit.text().strip()
        pw = pw_edit.text()   # Passwort nicht strippen (Leerzeichen erlaubt)

        if chk_save.isChecked():
            if user:
                self._rdp_users[device_name] = user
            elif device_name in self._rdp_users:
                del self._rdp_users[device_name]
            if pw:
                self._rdp_passwords[device_name] = base64.b64encode(
                    pw.encode("utf-8")).decode("ascii")
            elif device_name in self._rdp_passwords:
                del self._rdp_passwords[device_name]
        else:
            # "Merken" abgewählt → gespeicherte Daten löschen
            self._rdp_users.pop(device_name, None)
            self._rdp_passwords.pop(device_name, None)

        self._save_settings()
        self._refresh_rdp_creds_ui()
        return user or None, pw or None

    # ── System Tray ───────────────────────────────────────────────────────

    def _setup_tray(self):
        """System-Tray-Icon mit Kontextmenü einrichten."""
        self._tray = QSystemTrayIcon(get_app_icon(), self)
        self._tray.setToolTip("VPN Connect - Getrennt")

        menu = QMenu()
        act_show = QAction("Anzeigen", self)
        act_show.triggered.connect(self._tray_show)
        menu.addAction(act_show)

        menu.addSeparator()

        self.tray_connect_menu = menu.addMenu("Verbinden mit...")

        self._tray_act_toggle = QAction("Trennen", self)
        self._tray_act_toggle.triggered.connect(self._tray_toggle_vpn)
        self._tray_act_toggle.setVisible(False)
        menu.addAction(self._tray_act_toggle)

        menu.addSeparator()

        act_quit = QAction("Beenden", self)
        act_quit.triggered.connect(self._tray_quit)
        menu.addAction(act_quit)

        self._tray.setContextMenu(menu)
        self._tray.activated.connect(self._tray_activated)
        self._tray.show()

    def _tray_show(self):
        self.showNormal()
        self.activateWindow()

    def _tray_activated(self, reason):
        if reason == QSystemTrayIcon.ActivationReason.DoubleClick:
            self._tray_show()

    def _tray_toggle_vpn(self):
        if self.vpn_connected:
            self._on_disconnect()
        else:
            self._on_connect()

    def _tray_quit(self):
        """Wirklich beenden (über Tray)."""
        global _active_config
        self._watchdog_timer.stop()   # kein Auto-Reconnect beim Beenden
        self._external_tunnel_timer.stop()
        self._reconnect_retries = 0
        if self.active_config:
            disconnect_vpn(self.active_config)
        _active_config = None
        self.active_config = None
        self._stop_auto_refresh()
        self._save_settings()
        _cleanup_temp_rdp()
        self._remove_split_routes()
        _stop_dialog_dismisser()
        if self._tray:
            self._tray.hide()
        QApplication.quit()

    # ── Close Event ────────────────────────────────────────────────────────

    def closeEvent(self, event):
        # Bei verbundenem VPN: In Tray minimieren statt schließen
        if self.vpn_connected and self._tray and self._tray.isVisible():
            self._save_settings()       # ← Settings sofort sichern vor dem Verstecken
            self.hide()
            self._tray.showMessage(
                "VPN Connect",
                "App läuft im Hintergrund weiter.\nDoppelklick auf Tray-Icon zum Öffnen.",
                QSystemTrayIcon.MessageIcon.Information, 3000)
            event.ignore()
            return

        global _active_config
        if self.active_config:
            reply = QMessageBox.question(
                self, "Beenden",
                "VPN ist verbunden.\nTrennen und beenden?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            if reply != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            self._watchdog_timer.stop()   # kein Auto-Reconnect beim Beenden
            self._external_tunnel_timer.stop()
            self._reconnect_retries = 0
            disconnect_vpn(self.active_config)
        _active_config = None
        self.active_config = None
        self._stop_auto_refresh()
        self._external_tunnel_timer.stop()
        self._save_settings()
        _cleanup_temp_rdp()
        self._remove_split_routes()
        _stop_dialog_dismisser()
        if self._tray:
            self._tray.hide()
        event.accept()


# =============================================================================
#  MAIN
# =============================================================================

def main():
    global _app

    # Immer beim Start aufräumen – löscht .old-Datei von vorherigem Update
    _cleanup_old_exe()

    # Settings einlesen für Custom Accent Color vor UI-Erstellung
    try:
        settings_file = os.path.join(_base_dir, "vpn_settings.json")
        if os.path.exists(settings_file):
            with open(settings_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                acc = data.get("accent_color")
                if acc:
                    _apply_accent_color(acc)
    except Exception:
        pass

    if not is_admin():
        if not run_as_admin():
            try:
                ctypes.windll.user32.MessageBoxW(
                    None,
                    "VPN Connect benoetigt Administratorrechte fuer WireGuard.",
                    "VPN Connect",
                    0x10)
            except Exception:
                pass
        sys.exit()

    # Systemweiter Mutex für Inno Setup Installer-Koordination
    global _mutex
    if sys.platform == "win32":
        try:
            _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, "Global\\VPNConnectMutex")
        except Exception:
            pass

    app = QApplication(sys.argv)
    app.setWindowIcon(get_app_icon())
    app.setStyleSheet(get_global_qss())
    app.setStyle("Fusion")

    _app = VPNApp()
    _app.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
