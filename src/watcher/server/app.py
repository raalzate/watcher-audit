"""HTTP API: agent ingest (/api/v1/*) and audit dashboard (/api/*)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response

from ..common import remote_config
from . import reports
from .store import _SHA, LOG_GROUP_KEYS, Store

STATIC = Path(__file__).parent / "static"
SESSION_TTL = 8 * 3600
LOGIN_MAX_FAILS = 10      # intentos fallidos por IP...
LOGIN_WINDOW = 300        # ...en esta ventana (s), y luego se espera a que el más viejo salga de ella
CONFIRM_WORD = "BORRAR"


def create_app(data_dir: Path | str, *, heartbeat_timeout: float = 45, checkpoint_interval: float = 300,
               verify_interval: float = 3600, max_evidence_bytes: int = 100 * 1024 * 1024,
               monitor: bool = True) -> FastAPI:
    store = Store(data_dir)
    # Al arrancar no hay subidas en curso: lo que quede en tmp/ es de un proceso anterior (en Windows,
    # temporales read-only que dejó el fallo de store_evidence). Se quita el read-only y se borran.
    for leftover in (store.evidence_dir / "tmp").iterdir():
        try:
            os.chmod(leftover, 0o644)
            leftover.unlink()
        except OSError:
            pass
    app = FastAPI(title="Watcher Audit Repository", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    admin_sessions: dict[str, float] = {}
    failed_logins: dict[str, list[float]] = {}

    # ------------------------------------------------------------ background monitor
    def monitor_loop():
        last_checkpoint = last_verify = time.time()
        while True:
            time.sleep(min(10, heartbeat_timeout / 3))
            try:
                store.monitor_tick(heartbeat_timeout)
                if time.time() - last_checkpoint >= checkpoint_interval:
                    last_checkpoint = time.time()
                    store.checkpoint_all()
                if time.time() - last_verify >= verify_interval:
                    last_verify = time.time()
                    report = store.verify_all()
                    if not report["ok"]:
                        store.alert(None, "INTEGRITY_FAILURE", "critical",
                                    "La verificación periódica de integridad encontró inconsistencias")
            except Exception as e:  # keep monitoring alive
                print(f"monitor error: {e!r}")

    if monitor:
        threading.Thread(target=monitor_loop, name="monitor", daemon=True).start()

    # ------------------------------------------------------------ auth
    def agent(request: Request) -> str:
        header = request.headers.get("authorization", "")
        endpoint_id = store.auth_agent(header[7:]) if header.lower().startswith("bearer ") else None
        if not endpoint_id:
            raise HTTPException(401, "invalid agent credentials")
        return endpoint_id

    def admin(request: Request) -> str:
        token = request.cookies.get("watcher_session", "")
        if admin_sessions.get(token, 0) < time.time():
            admin_sessions.pop(token, None)
            raise HTTPException(401, "login required")
        return "admin"

    def ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    # ------------------------------------------------------------ agent API
    @app.post("/api/v1/enroll")
    async def enroll(request: Request):
        result = store.enroll(request.headers.get("x-enroll-token", ""), await request.json())
        if not result:
            raise HTTPException(403, "invalid enrollment token")
        return result

    @app.get("/api/v1/agent/head")
    def agent_head(endpoint_id: str = Depends(agent)):
        return store.head(endpoint_id)

    @app.post("/api/v1/heartbeat")
    async def heartbeat(request: Request, endpoint_id: str = Depends(agent)):
        return store.heartbeat(endpoint_id, await request.json())

    @app.post("/api/v1/events")
    async def post_events(request: Request, endpoint_id: str = Depends(agent)):
        body = await request.json()
        events = body.get("events") if isinstance(body, dict) else None
        if not isinstance(events, list) or len(events) > 1000:
            raise HTTPException(400, "expected {events: [...]} with at most 1000 events")
        status, payload = store.ingest(endpoint_id, events)
        return JSONResponse(payload, status_code=status)

    @app.put("/api/v1/evidence/{sha}")
    async def put_evidence(sha: str, request: Request, endpoint_id: str = Depends(agent)):
        if not _SHA.match(sha):
            raise HTTPException(400, "invalid sha256")
        tmp = store.evidence_dir / "tmp" / uuid.uuid4().hex
        digest, size = hashlib.sha256(), 0
        try:
            with open(tmp, "wb") as f:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > max_evidence_bytes:
                        return JSONResponse({"error": "evidence too large"}, status_code=413)
                    digest.update(chunk)
                    f.write(chunk)
            if digest.hexdigest() != sha:
                return JSONResponse({"error": "content does not match sha256"}, status_code=422)
            status = store.store_evidence(endpoint_id, sha, tmp, size)
        finally:
            tmp.unlink(missing_ok=True)
        return JSONResponse({"status": status, "sha256": sha}, status_code=201 if status == "stored" else 200)

    # ------------------------------------------------------------ dashboard auth
    def recent_fails(who: str) -> list[float]:
        recent = [t for t in failed_logins.get(who, []) if time.time() - t < LOGIN_WINDOW]
        failed_logins[who] = recent
        return recent

    def locked_out(who: str) -> JSONResponse | None:
        recent = recent_fails(who)
        if len(recent) < LOGIN_MAX_FAILS:
            return None
        wait = max(1, int(LOGIN_WINDOW - (time.time() - recent[-LOGIN_MAX_FAILS])) + 1)
        return JSONResponse({"detail": "too many failed attempts", "retry_after": wait}, status_code=429,
                            headers={"Retry-After": str(wait)})

    def wrong_password(who: str, action: str) -> JSONResponse:
        failed_logins[who] = recent_fails(who) + [time.time()]
        store.admin_action("?" if action == "LOGIN_FAILED" else "admin", action, {}, who)
        return locked_out(who) or JSONResponse(
            {"detail": "wrong password", "attempts_left": LOGIN_MAX_FAILS - len(failed_logins[who])}, status_code=401)

    def check_password(request: Request, password) -> JSONResponse | None:
        """Las acciones que borran piden la contraseña otra vez; cuenta como intento de login."""
        who = ip(request)
        blocked = locked_out(who)
        if blocked:
            return blocked
        if not hmac.compare_digest(str(password or ""), store.admin_password()):
            resp = wrong_password(who, "PASSWORD_CHECK_FAILED")
            resp.status_code = 429 if resp.status_code == 429 else 403   # 401 cerraría la sesión en el dashboard
            return resp
        return None

    @app.post("/api/login")
    async def login(request: Request):
        who = ip(request)
        blocked = locked_out(who)
        if blocked:
            return blocked
        body = await request.json()
        if not hmac.compare_digest(str(body.get("password", "")), store.admin_password()):
            return wrong_password(who, "LOGIN_FAILED")
        failed_logins.pop(who, None)
        token = secrets.token_urlsafe(32)
        admin_sessions[token] = time.time() + SESSION_TTL
        store.admin_action("admin", "LOGIN", {}, who)
        resp = JSONResponse({"ok": True})
        resp.set_cookie("watcher_session", token, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", max_age=SESSION_TTL)
        return resp

    @app.post("/api/logout")
    def logout(request: Request):
        admin_sessions.pop(request.cookies.get("watcher_session", ""), None)
        return {"ok": True}

    # ------------------------------------------------------------ dashboard API
    @app.get("/api/overview")
    def overview(_: str = Depends(admin)):
        day_ago = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 86400))
        one = lambda sql, p=(): store.q(sql, p)[0]["n"]  # noqa: E731
        endpoints = [e for e in store.endpoints() if e["state"] != "RETIRED"]
        return {
            "endpoints": len(endpoints),
            "states": {s: sum(1 for e in endpoints if e["state"] == s) for s in {e["state"] for e in endpoints}},
            "events_total": one("SELECT COUNT(*) AS n FROM events"),
            "events_24h": one("SELECT COUNT(*) AS n FROM events WHERE ts>=?", (day_ago,)),
            "evidence_objects": one("SELECT COUNT(*) AS n FROM evidence"),
            "evidence_bytes": one("SELECT COALESCE(SUM(size),0) AS n FROM evidence"),
            "open_alerts": one("SELECT COUNT(*) AS n FROM alerts WHERE acknowledged_at IS NULL AND severity<>'info'"),
            "active_sessions": one("SELECT COUNT(*) AS n FROM sessions WHERE ended IS NULL"),
            "by_type_24h": store.q("SELECT event_type, COUNT(*) AS n FROM events WHERE ts>=? GROUP BY event_type"
                                   " ORDER BY n DESC", (day_ago,)),
        }

    @app.get("/api/endpoints")
    def endpoints(_: str = Depends(admin)):
        return store.endpoints()

    @app.post("/api/endpoints/{endpoint_id}/audit")
    async def set_audit(endpoint_id: str, request: Request, who: str = Depends(admin)):
        enabled = bool((await request.json()).get("enabled"))
        if not store.q("SELECT 1 FROM endpoints WHERE id=?", (endpoint_id,)):
            raise HTTPException(404, "unknown endpoint")
        store.x("UPDATE endpoints SET desired_enabled=?, desired_rev=desired_rev+1, desired_by=? WHERE id=?",
                (int(enabled), who, endpoint_id))
        store.admin_action(who, "AUDIT_ENABLE" if enabled else "AUDIT_DISABLE", {"endpoint": endpoint_id}, ip(request))
        return {"ok": True, "note": "the agent applies it at its next heartbeat and records AUDIT_STARTED/AUDIT_STOPPED"}

    @app.post("/api/audit-all")
    async def set_audit_all(request: Request, who: str = Depends(admin)):
        """Pausar o reanudar la vigilancia en todos los equipos a la vez."""
        enabled = bool((await request.json()).get("enabled"))
        targets = [e["id"] for e in store.endpoints() if e["state"] not in ("RETIRED", "RETIRING")]
        for t in targets:
            store.x("UPDATE endpoints SET desired_enabled=?, desired_rev=desired_rev+1, desired_by=? WHERE id=?",
                    (int(enabled), who, t))
        store.admin_action(who, "AUDIT_ENABLE_ALL" if enabled else "AUDIT_DISABLE_ALL", {"endpoints": targets},
                           ip(request))
        return {"ok": True, "endpoints": len(targets)}

    @app.post("/api/endpoints/{endpoint_id}/retire")
    async def retire(endpoint_id: str, request: Request, who: str = Depends(admin)):
        """action: retire (el agente se desinstala en su próximo latido; purge borra además sus datos locales),
        cancel (mientras no lo haya hecho) o forget (equipo que ya no responde: sale de la lista ya)."""
        body = await request.json()
        action = body.get("action", "retire")
        ep = next((e for e in store.endpoints() if e["id"] == endpoint_id), None)
        if not ep:
            raise HTTPException(404, "unknown endpoint")
        if ep["state"] == "RETIRED":
            raise HTTPException(409, "El equipo ya está retirado.")
        if action == "retire":
            store.request_retire(endpoint_id, bool(body.get("purge")), who)
        elif action == "cancel":
            store.cancel_retire(endpoint_id)
        elif action == "forget":
            store.forget(endpoint_id)
        else:
            raise HTTPException(400, "action must be retire, cancel or forget")
        store.admin_action(who, {"retire": "ENDPOINT_RETIRE", "cancel": "ENDPOINT_RETIRE_CANCEL",
                                 "forget": "ENDPOINT_FORGET"}[action],
                           {"endpoint": endpoint_id, "hostname": ep["hostname"], "purge": bool(body.get("purge"))},
                           ip(request))
        return {"ok": True}

    # ------------------------------------------------------------ mantenimiento: empezar de cero
    @app.get("/api/repository")
    def repository(_: str = Depends(admin)):
        return {"stats": store.stats(), "archives": store.archives(), "confirm_word": CONFIRM_WORD}

    @app.post("/api/repository/reset")
    async def repository_reset(request: Request, who: str = Depends(admin)):
        body = await request.json()
        refused = check_password(request, body.get("password"))
        if refused:
            return refused
        if str(body.get("confirm", "")).strip().upper() != CONFIRM_WORD:
            raise HTTPException(400, f"Escriba {CONFIRM_WORD} para confirmar.")
        retired = 0
        if body.get("retire_all"):
            for e in store.endpoints():
                if e["state"] not in ("RETIRED", "RETIRING"):
                    store.request_retire(e["id"], bool(body.get("purge_endpoints")), who)
                    retired += 1
            store.admin_action(who, "ENDPOINT_RETIRE_ALL", {"endpoints": retired,
                                                            "purge": bool(body.get("purge_endpoints"))}, ip(request))
        detail = store.reset(body.get("mode", "archive") != "delete", who, ip(request))
        return {"ok": True, **detail, "retiring": retired}

    @app.post("/api/repository/archives/{name}/delete")
    async def delete_archive(name: str, request: Request, who: str = Depends(admin)):
        body = await request.json()
        refused = check_password(request, body.get("password"))
        if refused:
            return refused
        if not store.delete_archive(name):
            raise HTTPException(404, "unknown archive")
        store.admin_action(who, "ARCHIVE_DELETED", {"archive": name}, ip(request))
        return {"ok": True}

    @app.get("/api/endpoints/{endpoint_id}/config")
    def get_config(endpoint_id: str, _: str = Depends(admin)):
        ep = next((e for e in store.endpoints() if e["id"] == endpoint_id), None)
        if not ep:
            raise HTTPException(404, "unknown endpoint")
        detail = ep.get("detail") or {}
        desired = store.desired_config(endpoint_id)
        return {"endpoint": {"id": ep["id"], "hostname": ep["hostname"], "platform": ep["platform"],
                             "state": ep["state"], "enabled": ep["enabled"], "last_seen": ep["last_seen"]},
                "desired": desired, "reported": detail.get("config"), "applied_rev": detail.get("config_rev", 0),
                "watching": detail.get("watching", []),
                "pending": bool(desired and desired["rev"] > (detail.get("config_rev") or 0)),
                "labels": remote_config.LABELS, "max_mb": remote_config.MAX_EVIDENCE_MB}

    @app.post("/api/endpoints/{endpoint_id}/config")
    async def set_config(endpoint_id: str, request: Request, who: str = Depends(admin)):
        body = await request.json()
        settings, errors = remote_config.validate(body.get("settings"))
        if errors:
            return JSONResponse({"detail": "La configuración tiene errores.", "errors": errors}, status_code=422)
        targets = [e["id"] for e in store.endpoints()] if body.get("all") else [endpoint_id]
        if not body.get("all") and not store.q("SELECT 1 FROM endpoints WHERE id=?", (endpoint_id,)):
            raise HTTPException(404, "unknown endpoint")
        revs = {t: store.push_config(t, settings, who) for t in targets}
        store.admin_action(who, "CONFIG_PUSH" if settings else "CONFIG_RESET",
                           {"endpoints": targets, "settings": settings}, ip(request))
        return {"ok": True, "revs": revs, "endpoints": len(targets),
                "note": "Cada agente la aplica en su próximo latido, sin reiniciar."}

    def filters(request: Request) -> dict:
        return {k: v for k, v in request.query_params.items()
                if k in ("endpoint", "type", "category", "from", "to", "session", "q", "prefix", "order") and v}

    @app.get("/api/events")
    def events(request: Request, limit: int = 200, offset: int = 0, _: str = Depends(admin)):
        return store.events(filters(request), min(max(limit, 1), 1000), max(offset, 0))

    @app.get("/api/logs/groups")
    def log_groups(_: str = Depends(admin)):
        return store.log_groups()

    @app.get("/api/logs/streams")
    def log_streams(group: str = "all", bucket: str = "hour", endpoint: str = "", since: str = "",
                    limit: int = 100, offset: int = 0, _: str = Depends(admin)):
        if group not in LOG_GROUP_KEYS:
            raise HTTPException(404, "unknown log group")
        return store.log_streams(group, bucket, endpoint or None, since or None,
                                 min(max(limit, 1), 500), max(offset, 0))

    @app.get("/api/event-types")
    def event_types(_: str = Depends(admin)):
        return [r["event_type"] for r in store.q("SELECT DISTINCT event_type FROM events ORDER BY 1")]

    @app.get("/api/sessions")
    def sessions(_: str = Depends(admin)):
        rows = store.q("SELECT s.*, e.hostname FROM sessions s LEFT JOIN endpoints e ON e.id=s.endpoint_id"
                       " ORDER BY s.started DESC LIMIT 500")
        for r in rows:
            r["detail"] = json.loads(r["detail"] or "{}")
        return rows

    @app.get("/api/evidence")
    def evidence(_: str = Depends(admin)):
        return store.q(
            "SELECT v.sha256, v.size, v.stored_at, v.endpoint_id,"
            " (SELECT COUNT(*) FROM events e WHERE e.evidence_sha256=v.sha256) AS events,"
            " (SELECT e.path FROM events e WHERE e.evidence_sha256=v.sha256 AND e.path IS NOT NULL LIMIT 1) AS path"
            " FROM evidence v ORDER BY v.stored_at DESC LIMIT 1000")

    @app.get("/api/evidence/{sha}/download")
    def download(sha: str, request: Request, who: str = Depends(admin)):
        if not _SHA.match(sha) or not store.q("SELECT 1 FROM evidence WHERE sha256=?", (sha,)):
            raise HTTPException(404, "evidence not found")
        store.x("INSERT INTO evidence_access(ts, who, sha256, action, ip) VALUES(?,?,?,?,?)",
                (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), who, sha, "DOWNLOAD", ip(request)))
        name = store.q("SELECT path FROM events WHERE evidence_sha256=? AND path IS NOT NULL LIMIT 1", (sha,))
        base = (name[0]["path"].replace("\\", "/").rsplit("/", 1)[-1] if name else "evidence").replace('"', "")
        return FileResponse(store.evidence_path(sha), media_type="application/octet-stream",
                            filename=f"{sha[:12]}_{base}", headers={"X-Evidence-SHA256": sha})

    @app.get("/api/alerts")
    def alerts(_: str = Depends(admin)):
        return store.q("SELECT a.*, e.hostname FROM alerts a LEFT JOIN endpoints e ON e.id=a.endpoint_id"
                       " ORDER BY a.id DESC LIMIT 500")

    @app.post("/api/alerts/{alert_id}/ack")
    def ack(alert_id: int, request: Request, who: str = Depends(admin)):
        store.x("UPDATE alerts SET acknowledged_at=?, acknowledged_by=? WHERE id=? AND acknowledged_at IS NULL",
                (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), who, alert_id))
        store.admin_action(who, "ALERT_ACK", {"alert": alert_id}, ip(request))
        return {"ok": True}

    @app.post("/api/integrity/verify")
    def integrity(request: Request, who: str = Depends(admin)):
        report = store.verify_all()
        store.admin_action(who, "INTEGRITY_VERIFY", {"ok": report["ok"]}, ip(request))
        if not report["ok"]:
            store.alert(None, "INTEGRITY_FAILURE", "critical", "La verificación de integridad encontró inconsistencias")
        return report

    @app.post("/api/integrity/checkpoint")
    def checkpoint(request: Request, who: str = Depends(admin)):
        made = store.checkpoint_all()
        store.admin_action(who, "CHECKPOINT", {"created": made}, ip(request))
        return {"created": made}

    @app.get("/api/checkpoints")
    def checkpoints(_: str = Depends(admin)):
        return store.q("SELECT c.*, e.hostname FROM checkpoints c LEFT JOIN endpoints e ON e.id=c.endpoint_id"
                       " ORDER BY c.id DESC LIMIT 200")

    @app.get("/api/access-log")
    def access_log(_: str = Depends(admin)):
        return {"evidence": store.q("SELECT * FROM evidence_access ORDER BY id DESC LIMIT 200"),
                "admin": store.q("SELECT * FROM admin_actions ORDER BY id DESC LIMIT 200")}

    @app.get("/api/export")
    def export(request: Request, format: str = "json", tz: str = "", who: str = Depends(admin)):
        f = filters(request)
        rows = store.events(f, limit=100000)
        rows.reverse()  # chronological
        store.admin_action(who, "EXPORT", {"format": format, "filters": f, "events": len(rows)}, ip(request))
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        if format == "csv":  # para personas: español, hora local, «;» para Excel en español
            zone = reports.tz_from_js(tz or None)
            ctx = reports.Context(store)
            text = reports.csv_text([reports.human_row(r, ctx, zone) for r in rows], zone)
            return Response(text.encode("utf-8"), media_type="text/csv; charset=utf-8", headers={
                "Content-Disposition": f'attachment; filename="watcher-eventos-{stamp}.csv"'})
        bodies = [r["body"] for r in rows]
        payload = {"exported_at": stamp, "filters": f, "count": len(bodies),
                   "content_sha256": hashlib.sha256(json.dumps(bodies, sort_keys=True).encode()).hexdigest(),
                   "events": bodies}
        return Response(json.dumps(payload, indent=1), media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="watcher-export-{stamp}.json"'})

    # ------------------------------------------------------------ búsqueda e informes para personas
    @app.get("/api/files/search")
    def file_search(q: str = "", endpoint: str = "", tz: str = "", _: str = Depends(admin)):
        return reports.search_files(store, q, reports.tz_from_js(tz or None), endpoint or None)

    @app.get("/api/report")
    def report(request: Request, q: str = "", session: str = "", endpoint: str = "", tz: str = "",
               format: str = "zip", who: str = Depends(admin)):
        """Informe ZIP (informe.html + eventos.csv + copias + manifiesto) de una búsqueda, una sesión o un periodo."""
        zone = reports.tz_from_js(tz or None)
        ctx = reports.Context(store)
        files = None
        if q:
            found = reports.search_files(store, q, zone, endpoint or None)
            files = found["files"]
            rows = sorted((e for f in files for e in f["eventos"]), key=lambda e: e["ts"])
            title = f"Archivos que coinciden con «{q}»"
            criteria = [("Búsqueda", q), ("Archivos encontrados", str(len(files)))]
        else:
            f = {k: v for k, v in filters(request).items() if k in ("endpoint", "from", "to", "session", "type")}
            if session:
                s = store.q("SELECT * FROM sessions WHERE session_id=?", (session,))
                if not s:
                    raise HTTPException(404, "unknown session")
                s = s[0]
                detail = json.loads(s["detail"] or "{}")
                label = reports.session_text({**detail, "provider": s["provider"], "remote_host": s["remote"]})
                title = f"Sesión remota {label}"
                criteria = [("Sesión", label), ("Equipo", ctx.host(s["endpoint_id"])),
                            ("Desde", reports.local(s["started"], zone)),
                            ("Hasta", reports.local(s["ended"], zone) if s["ended"] else "sigue abierta")]
            else:
                title = "Actividad del periodo"
                criteria = [("Equipo", ctx.host(f.get("endpoint")) or "todos"), ("Desde", f.get("from") or "el inicio"),
                            ("Hasta", f.get("to") or "ahora")]
            raw = store.events(f, limit=reports.MAX_REPORT_EVENTS)
            raw.reverse()
            rows = [reports.human_row(r, ctx, zone) for r in raw]
        criteria.append(("Zona horaria", reports.tz_name(zone)))
        stamp = reports.stamp()
        if format == "csv":
            store.admin_action(who, "REPORT", {"format": "csv", "q": q, "session": session, "events": len(rows)},
                               ip(request))
            return Response(reports.csv_text(rows, zone).encode("utf-8"), media_type="text/csv; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="watcher-informe-{stamp}.csv"'})
        data, shas = reports.build_zip(store, ctx, title, criteria, rows, files, zone, who)
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for sha in shas:  # cada copia incluida cuenta como descarga de evidencia
            store.x("INSERT INTO evidence_access(ts, who, sha256, action, ip) VALUES(?,?,?,?,?)",
                    (now, who, sha, "DOWNLOAD_IN_REPORT", ip(request)))
        store.admin_action(who, "REPORT", {"format": "zip", "q": q, "session": session, "events": len(rows),
                                           "evidence": len(shas)}, ip(request))
        return Response(data, media_type="application/zip", headers={
            "Content-Disposition": f'attachment; filename="watcher-informe-{stamp}.zip"'})

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html", headers={
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                       "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

    return app
