"""Retiro del equipo pedido desde el dashboard: el agente se desinstala solo.

Se llama cuando el agente ya registró AGENT_RETIRED, entregó lo pendiente y cerró su cola. Lo que
queda en el equipo:

- La identidad (credentials.json) pasa a credentials.retired.json: el agente no vuelve a arrancar con
  ella, y si se reinstala se enrola como equipo nuevo.
- Sin «borrar datos», la cola y las copias quedan en data.retired-<fecha>/ (watcher-agent recover las
  puede reenviar). Con «borrar datos» se borra la carpeta del agente entera.
- El desinstalador corre aparte y espera a que este proceso termine: en Windows el uninstall.ps1 que
  dejó el instalador (solo la parte del agente: si el repositorio está en el mismo equipo, sigue), en
  macOS el LaunchDaemon y /Library/Watcher. Sin instalador (desarrollo, Linux) solo queda retirado.
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

MAC_LABEL = "com.watcher.audit-agent"
MAC_PLIST = Path("/Library/LaunchDaemons") / f"{MAC_LABEL}.plist"
MAC_APP = Path("/Library/Watcher")


def finish(home: Path, purge: bool, log) -> str:
    """Deja el equipo retirado y lanza el desinstalador. Devuelve qué hizo, para el log."""
    home = Path(home)
    creds = home / "credentials.json"
    if creds.exists():
        os.replace(creds, home / "credentials.retired.json")
    (home / "RETIRED.txt").write_text(
        f"Equipo retirado desde el dashboard el {time.strftime('%Y-%m-%d %H:%M:%S')}.\n"
        "Para volver a vigilarlo, instale el agente de nuevo: se enrola como equipo nuevo.\n", encoding="utf-8")
    if not purge:
        data = home / "data"
        if data.exists():
            try:
                os.replace(data, home / f"data.retired-{time.strftime('%Y%m%dT%H%M%S')}")
            except OSError as e:   # Windows: algún archivo aún abierto; queda donde está
                log(f"could not set aside the local queue: {e!r}")
    try:
        if sys.platform == "win32":
            return _windows(home, purge)
        if sys.platform == "darwin" and MAC_PLIST.exists():
            return _macos(home, purge)
    except OSError as e:
        log(f"could not launch the uninstaller: {e!r}")
    if purge:
        shutil.rmtree(home, ignore_errors=True)
        return "local data deleted; no installer to remove"
    return "retired; no installer to remove"


def _windows(home: Path, purge: bool) -> str:
    script = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Watcher" / "uninstall.ps1"
    if not script.exists():
        if purge:
            shutil.rmtree(home, ignore_errors=True)
        return f"no {script}; retired without uninstalling"
    # Se copia fuera de Program Files\Watcher, que el desinstalador borra.
    copy = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp" / f"watcher-retiro-{os.getpid()}.ps1"
    shutil.copyfile(script, copy)
    args = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(copy),
            "-Si", "-SoloAgente", "-EsperarPid", str(os.getpid())] + (["-BorrarDatos"] if purge else [])
    base = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    try:   # fuera del job del servicio o de la tarea programada, para que pararlos no lo mate
        subprocess.Popen(args, creationflags=base | subprocess.CREATE_BREAKAWAY_FROM_JOB, close_fds=True)
    except OSError:
        subprocess.Popen(args, creationflags=base, close_fds=True)
    return f"uninstaller launched ({copy})"


def _macos(home: Path, purge: bool) -> str:
    q = shlex.quote
    steps = [f"while kill -0 {os.getpid()} 2>/dev/null; do sleep 1; done",
             f"launchctl bootout system/{MAC_LABEL} 2>/dev/null",
             f"rm -f {q(str(MAC_PLIST))}", f"rm -rf {q(str(MAC_APP))}"]
    if purge:
        steps.append(f"rm -rf {q(str(home))}")
    # Sesión propia: launchd mata el grupo de procesos del agente al sacarlo.
    subprocess.Popen(["/bin/sh", "-c", "; ".join(steps)], start_new_session=True, close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return "uninstaller launched (launchd)"
