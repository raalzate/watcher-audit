"""watcher-agent: enroll | run | stop | enable | disable | status"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import signal
import socket
import sys
from pathlib import Path

from .. import __version__
from .config import default_home, load_config, load_credentials, save_credentials
from .spool import Spool
from .transport import Client, TransportError


def cmd_enroll(home: Path, args) -> int:
    if load_credentials(home) and not args.force:
        print(f"already enrolled ({home / 'credentials.json'}); use --force to re-enroll", file=sys.stderr)
        return 1
    cfg = load_config(home)["server"]
    cfg["url"] = args.server or cfg["url"]
    if args.ca_file:
        cfg["ca_file"] = args.ca_file
    try:
        status, resp = Client(cfg).request(
            "POST", "/api/v1/enroll", headers={"X-Enroll-Token": args.token},
            body={"hostname": socket.gethostname(), "platform": sys.platform, "os_version": platform.platform(),
                  "agent_version": __version__})
    except TransportError as e:
        print(f"cannot reach repository: {e}", file=sys.stderr)
        return 2
    if status != 200:
        print(f"enrollment rejected: HTTP {status} {resp}", file=sys.stderr)
        return 2
    save_credentials(home, {"endpoint_id": resp["endpoint_id"], "api_key": resp["api_key"], "server_url": cfg["url"]})
    print(f"enrolled as {resp['endpoint_id']}")
    return 0


def cmd_run(home: Path, _args) -> int:
    from .core import Agent, NotEnrolled
    try:
        agent = Agent(home)
    except (NotEnrolled, TransportError) as e:
        print(str(e), file=sys.stderr)
        return 2
    for name in ("SIGTERM", "SIGINT", "SIGHUP", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, lambda *_a, n=name: agent.request_stop(f"signal:{n}"))
    if sys.platform == "win32":
        _windows_console_handler(agent)
    agent.run()
    return 0


def _windows_console_handler(agent) -> None:
    """Fuera del servicio (tarea programada o consola), Windows avisa con CTRL_CLOSE_EVENT /
    CTRL_SHUTDOWN_EVENT antes de matar el proceso. Sin este handler cada apagado del equipo quedaba
    como AGENT_UNCLEAN_SHUTDOWN (alerta high). Con él se registra AGENT_STOPPED con el motivo.
    CTRL_LOGOFF_EVENT se ignora a propósito: que un usuario cierre sesión no detiene la auditoría."""
    import ctypes
    from ctypes import wintypes

    reasons = {0: "ctrl_c", 1: "ctrl_break", 2: "console_close", 6: "system_shutdown"}
    logoff = 5
    routine = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)

    def handler(ctrl_type: int) -> bool:
        if ctrl_type == logoff:
            return True                      # True = manejado: el proceso sigue vivo
        agent.request_stop(reasons.get(ctrl_type, f"console_event_{ctrl_type}"))
        agent.finished.wait(4)               # Windows da ~5 s antes de terminar el proceso
        return True

    agent._console_handler = routine(handler)  # la referencia debe vivir tanto como el proceso
    if not ctypes.windll.kernel32.SetConsoleCtrlHandler(agent._console_handler, True):
        agent.log("could not install the Windows console control handler")


def cmd_stop(home: Path, args) -> int:
    """Parada limpia pedida desde otro proceso: queda AGENT_STOPPED (con quién la pidió) en el
    repositorio, en vez de la alerta de apagado sucio que deja matar el proceso."""
    import time
    if not (home / "data" / "spool.db").exists():
        print("agent has never run here; nothing to stop")
        return 0
    spool = Spool(home / "data" / "spool.db")
    spool.kv_set("stop_request", f"local_cli:{getpass.getuser()}")
    spool.close()
    deadline = time.monotonic() + args.wait
    path = home / "status.json"
    while time.monotonic() < deadline:
        try:
            status = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            status = {}
        if status.get("state") == "STOPPED" or not _pid_alive(status.get("pid", -1)):
            print("agent stopped (recorded centrally as AGENT_STOPPED)")
            return 0
        time.sleep(0.5)
    print(f"agent did not stop within {args.wait:g}s", file=sys.stderr)
    return 1


def cmd_toggle(home: Path, enable: bool) -> int:
    if not load_credentials(home):
        print("agent is not enrolled", file=sys.stderr)
        return 2
    spool = Spool(home / "data" / "spool.db")
    spool.kv_set("enabled_by", f"local_cli:{getpass.getuser()}")
    spool.kv_set("enabled", "1" if enable else "0")
    spool.close()
    print("audit ENABLE requested" if enable else "audit DISABLE requested",
          "(the running agent applies it within a second and records it centrally)")
    return 0


def _find_spool(source: Path) -> Path | None:
    """Accepts the spool file, the old data folder or the backup folder that holds data/."""
    for candidate in (source, source / "spool.db", source / "data" / "spool.db"):
        if candidate.is_file():
            return candidate
    return None


def cmd_recover(home: Path, args) -> int:
    """Re-queue the unsent events of an old spool (left behind by a re-enrollment) under the current
    identity. Each event keeps its event_id, timestamp and content; it is re-chained on top of the
    current spool and carries `recovered` with its original endpoint, seq and hash. A RECOVERY event
    records the import, so the repository shows that these events were re-sealed and from where."""
    import hashlib
    import shutil
    import sqlite3
    import time
    import uuid

    from ..common.chain import iso
    creds = load_credentials(home)
    if not creds:
        print(f"not enrolled ({home / 'credentials.json'}); run `watcher-agent enroll` first", file=sys.stderr)
        return 2
    status_path = home / "status.json"
    if status_path.exists():
        status = json.loads(status_path.read_text(encoding="utf-8"))
        if status.get("state") != "STOPPED" and _pid_alive(status.get("pid", -1)):
            print("the agent is running: stop it first (Stop-ScheduledTask WatcherAuditAgent / watcher-agent stop)",
                  file=sys.stderr)
            return 1
    source = _find_spool(Path(args.source))
    if source is None:
        print(f"no spool.db found in {args.source}", file=sys.stderr)
        return 2
    target = home / "data" / "spool.db"
    if target.exists() and source.resolve() == target.resolve():
        print("source is the agent's current spool", file=sys.stderr)
        return 2

    old = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        rows = [json.loads(b) for (b,) in old.execute("SELECT body FROM events ORDER BY seq")]
        evidence = [r[0] for r in old.execute("SELECT sha256 FROM evidence_queue ORDER BY queued_at")]
    finally:
        old.close()
    if not rows:
        print(f"no pending events in {source}")
        return 0
    fingerprint = rows[-1]["integrity"]["event_hash"]
    spool = Spool(target)
    try:
        if spool.kv_get(f"recovered:{fingerprint}") and not args.force:
            print(f"{source} was already recovered into this agent; use --force to import it again",
                  file=sys.stderr)
            return 1
        endpoint_id = creds["endpoint_id"]
        for ev in rows:
            ev["recovered"] = {"from_endpoint_id": ev.get("endpoint_id"), "original_seq": ev.get("seq"),
                               "original_hash": ev["integrity"]["event_hash"]}
            ev["endpoint_id"] = endpoint_id
        old_ids = sorted({ev["recovered"]["from_endpoint_id"] for ev in rows if ev["recovered"]["from_endpoint_id"]})
        summary = {
            "event_id": str(uuid.uuid4()), "endpoint_id": endpoint_id, "timestamp": iso(), "recorded_at": iso(),
            "event_type": "SPOOL_RECOVERED", "actor": {"user": getpass.getuser()}, "resource": {"path": str(source)},
            "session": None, "evidence": None,
            "data": {"events": len(rows), "from_endpoint_ids": old_ids,
                     "original_seq_range": [rows[0].get("seq"), rows[-1].get("seq")],
                     "original_head_hash": fingerprint,
                     "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
            "agent": {"version": __version__, "platform": sys.platform},
        }
        spool.append_many([summary] + rows)
        staging_old, staging_new = source.parent / "staging", home / "data" / "staging"
        staging_new.mkdir(parents=True, exist_ok=True)
        copied = 0
        for sha in evidence:
            src = staging_old / sha
            if src.is_file() and not spool.evidence_known(sha):
                shutil.copy2(src, staging_new / sha)
                spool.evidence_enqueue(sha, src.stat().st_size)
                copied += 1
        spool.kv_set(f"recovered:{fingerprint}", iso(time.time()))
    finally:
        spool.close()
    print(f"recovered {len(rows)} events and {copied} evidence files from {source} as {endpoint_id}; "
          "they are sent when the agent starts")
    return 0


def _pid_alive(pid: int) -> bool:
    import psutil
    return psutil.pid_exists(pid)


def cmd_status(home: Path, args) -> int:
    path = home / "status.json"
    if not path.exists():
        print(json.dumps({"state": "STOPPED", "detail": "agent has never run", "home": str(home)}, indent=2))
        return 3
    status = json.loads(path.read_text(encoding="utf-8"))
    if status["state"] != "STOPPED" and not _pid_alive(status.get("pid", -1)):
        status["state"] = "STOPPED"
        status["detail"] = "process not running and no clean shutdown recorded"
    if args.json:
        print(json.dumps(status, indent=2))
    else:
        print(f"Watcher audit agent {status['version']}  —  {status['state']}")
        for key in ("endpoint_id", "server", "connected", "enabled", "sources", "degraded", "spool_depth",
                    "last_sent_at", "last_send_error", "config_sha256", "updated_at"):
            print(f"  {key:16} {status.get(key)}")
    return 0 if status["state"] in ("ACTIVE", "DISABLED") else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="watcher-agent", description="Endpoint audit agent (observe and record only)")
    parser.add_argument("--home", default=os.environ.get("WATCHER_HOME"), help="agent directory (config, data)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    enroll = sub.add_parser("enroll", help="register this endpoint with the central repository")
    enroll.add_argument("--server", help="https://host:port of the repository")
    enroll.add_argument("--token", required=True, help="enrollment token issued by the repository")
    enroll.add_argument("--ca-file", help="CA bundle for the repository certificate")
    enroll.add_argument("--force", action="store_true")
    sub.add_parser("run", help="run in the foreground (what the service/daemon executes)")
    stop = sub.add_parser("stop", help="ask the running agent to stop cleanly (recorded centrally)")
    stop.add_argument("--wait", type=float, default=15, help="seconds to wait for it to stop")
    sub.add_parser("enable", help="turn auditing on")
    sub.add_parser("disable", help="turn auditing off (recorded centrally)")
    status = sub.add_parser("status", help="show the verifiable agent state")
    status.add_argument("--json", action="store_true")
    recover = sub.add_parser("recover", help="re-queue unsent events of an old spool (after re-enrolling)")
    recover.add_argument("source", help="old spool.db, its data folder, or the backup folder that holds data/")
    recover.add_argument("--force", action="store_true", help="import even if this spool was already recovered")
    args = parser.parse_args(argv)
    home = Path(args.home) if args.home else default_home()
    if args.cmd == "enroll":
        return cmd_enroll(home, args)
    if args.cmd == "run":
        return cmd_run(home, args)
    if args.cmd == "stop":
        return cmd_stop(home, args)
    if args.cmd in ("enable", "disable"):
        return cmd_toggle(home, args.cmd == "enable")
    if args.cmd == "recover":
        return cmd_recover(home, args)
    return cmd_status(home, args)


if __name__ == "__main__":
    sys.exit(main())
