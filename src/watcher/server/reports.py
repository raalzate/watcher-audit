"""Informes para personas: frases en español, hora local, búsqueda de archivos e informe ZIP.

Todo lo que viene de los equipos (rutas, nombres, líneas de comando) es dato no confiable: en el HTML se
escapa siempre y en el CSV se neutralizan las fórmulas de hoja de cálculo.
"""
from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

MAX_REPORT_EVENTS = 100_000
MAX_REPORT_EVIDENCE_BYTES = 300 * 1024 * 1024

FILE_TYPES = ("FILE_CREATED", "FILE_MODIFIED", "FILE_DELETED", "FILE_MOVED", "FILE_RENAMED", "FILE_COPIED",
              "DIRECTORY_CREATED")

# ---------------------------------------------------------------- hora local
def tz_from_js(offset: str | int | None) -> timezone:
    """`offset` es Date.getTimezoneOffset() del navegador (minutos al oeste de UTC: Colombia = 300)."""
    try:
        return timezone(timedelta(minutes=-int(offset)))
    except (TypeError, ValueError):
        return datetime.now().astimezone().tzinfo  # hora del servidor


def local(ts: str | None, tz) -> str:
    if not ts:
        return ""
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(tz).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ts


def tz_name(tz) -> str:
    off = datetime.now(tz).utcoffset() or timedelta(0)
    minutes = int(off.total_seconds() // 60)
    return "UTC" + ("+" if minutes >= 0 else "-") + f"{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


# ---------------------------------------------------------------- frases
def _name(path: str | None) -> str:
    return (path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or (path or "")


def _dir(path: str | None) -> str:
    p = path or ""
    i = max(p.rfind("/"), p.rfind("\\"))
    if i <= 0:
        return ""
    return p[:i + 1] if p[i - 1] == ":" else p[:i]   # raíz de unidad: «E:\\», no «E:»


_UNSAFE = re.compile(r'[<>:"/\\|?*]')


def describe(ev: dict) -> str:
    """Una frase en español que cualquiera entiende."""
    t = ev.get("event_type", "")
    a, r, d = ev.get("actor") or {}, ev.get("resource") or {}, ev.get("data") or {}
    who = a.get("user") or d.get("user")
    prog = a.get("process")
    path = r.get("path")
    name = _name(path)
    con = f" con {prog}" if prog else ""
    sujeto = who or "Alguien"

    def accion(verbo_activo: str, verbo_pasivo: str, resto: str) -> str:
        return f"{who} {verbo_activo} {resto}{con}" if who else f"{verbo_pasivo} {resto}{con}"

    if t == "FILE_CREATED":
        return accion("creó", "Se creó", f"«{name}» en {_dir(path) or path}")
    if t == "FILE_MODIFIED":
        return accion("modificó", "Se modificó", f"«{name}» en {_dir(path) or path}")
    if t == "FILE_DELETED":
        return accion("borró", "Se borró", f"«{name}» de {_dir(path) or path}")
    if t == "FILE_MOVED":
        return accion("movió", "Se movió", f"«{name}» de {_dir(r.get('previous_path')) or r.get('previous_path')}"
                                           f" a {_dir(path) or path}")
    if t == "FILE_RENAMED":
        return accion("renombró", "Se renombró", f"«{_name(r.get('previous_path'))}» a «{name}»")
    if t == "FILE_COPIED":
        return accion("copió", "Se copió", f"«{name}» desde {d.get('source_path') or 'otro archivo igual'}"
                                           f" hacia {_dir(path) or path}")
    if t == "DIRECTORY_CREATED":
        return accion("creó la carpeta", "Se creó la carpeta", f"«{name}» en {_dir(path) or path}")
    if t == "PROCESS_STARTED":
        cmd = a.get("cmdline") or ""
        extra = f": {cmd}" if cmd and cmd.strip('"').lower() != (a.get("exe") or "").lower() else ""
        return f"{sujeto} abrió {prog or a.get('exe') or 'un programa'}{extra}"
    if t == "POWERSHELL_SCRIPTBLOCK":
        return f"{sujeto} ejecutó un bloque de PowerShell"
    if t in ("REMOTE_SESSION_STARTED", "REMOTE_SESSION_ENDED"):
        verbo = "Empieza" if t.endswith("STARTED") else "Termina"
        return f"{verbo} una sesión remota de {session_text(d)}"
    if t == "REMOTE_TRANSFER_DETECTED":
        return f"Transferencia de archivos por {session_text(d)}"
    if t == "REMOVABLE_MEDIA_CONNECTED":
        label = f" «{d['label']}»" if d.get("label") else ""
        return f"Se conectó la memoria USB{label} en {path}"
    if t == "REMOVABLE_MEDIA_REMOVED":
        return f"Se retiró la memoria USB de {path}"
    if t == "AGENT_STARTED":
        return "Arrancó el agente de auditoría"
    if t == "AGENT_STOPPED":
        return "Se detuvo el agente de auditoría"
    if t == "AGENT_UNCLEAN_SHUTDOWN":
        return "El agente se cerró sin apagado limpio (reinicio, corte o proceso terminado)"
    if t == "AUDIT_STOPPED":
        return "Se desactivó la auditoría"
    if t == "AUDIT_STARTED":
        return "Se activó la auditoría"
    if t == "CONFIG_CHANGED":
        origen = {"dashboard": " desde el dashboard", "config.toml": " en el archivo config.toml del equipo"}
        cambios = "; ".join(d.get("changes") or [])
        return (f"Cambió la configuración del agente{origen.get(d.get('by'), '')}"
                + (f": {cambios}" if cambios else ""))
    if t == "CONFIG_REJECTED":
        return "El agente rechazó una configuración inválida: " + "; ".join(d.get("errors") or [])
    if t == "BASELINE_COMPLETED":
        return f"El agente terminó de revisar las carpetas vigiladas ({d.get('files', '?')} archivos)"
    if t == "TAMPER_DETECTED":
        return "El agente detectó que alguien alteró su propio código"
    simple = {k: v for k, v in d.items() if isinstance(v, (str, int, float)) and v != ""}
    detalle = ", ".join(f"{k}: {v}" for k, v in list(simple.items())[:4])
    return t.replace("_", " ").capitalize() + (f" ({detalle})" if detalle else "")


def session_text(d: dict) -> str:
    provider = d.get("provider") or "acceso remoto"
    remote = d.get("remote_host") or d.get("remote")
    partner = d.get("partner_name")
    if remote:
        return f"{provider} · ID {remote}" + (f" ({partner})" if partner else "")
    return f"{provider} (sin ID: detectada por el proceso)"


# ---------------------------------------------------------------- sesiones y evidencias
class Context:
    """Datos de apoyo cargados una vez por consulta: equipos, sesiones y evidencias guardadas."""

    def __init__(self, store):
        self.hosts = {r["id"]: r["hostname"] for r in store.q("SELECT id, hostname FROM endpoints")}
        self.sessions: dict[str, list[dict]] = {}
        for s in store.q("SELECT * FROM sessions ORDER BY started"):
            s["detail"] = json.loads(s["detail"] or "{}")
            s["label"] = session_text({**s["detail"], "provider": s["provider"],
                                       "remote_host": s["remote"] or s["detail"].get("remote_host")})
            self.sessions.setdefault(s["endpoint_id"], []).append(s)
        self.evidence = {r["sha256"]: r["size"] for r in store.q("SELECT sha256, size FROM evidence")}

    def host(self, endpoint_id: str | None) -> str:
        return self.hosts.get(endpoint_id) or endpoint_id or ""

    def session_at(self, endpoint_id: str, ts: str) -> list[dict]:
        """Sesiones remotas abiertas en ese equipo a esa hora (correlación temporal, no causal)."""
        return [s for s in self.sessions.get(endpoint_id, [])
                if s["started"] <= ts and (s["ended"] is None or ts <= s["ended"])]

    def evidence_of(self, row: dict) -> str | None:
        sha = row.get("evidence_sha256") or (row["body"].get("resource") or {}).get("sha256")
        return sha if sha in self.evidence else None


def human_row(row: dict, ctx: Context, tz) -> dict:
    b = row["body"]
    a, r = b.get("actor") or {}, b.get("resource") or {}
    sessions = ctx.session_at(row["endpoint_id"], row["ts"])
    return {
        "ts": row["ts"], "hora": local(row["ts"], tz), "equipo": ctx.host(row["endpoint_id"]),
        "endpoint_id": row["endpoint_id"], "usuario": a.get("user") or row.get("user") or "",
        "descripcion": describe(b), "tipo": row["event_type"], "archivo": _name(r.get("path")) if r.get("path") else "",
        "ruta": r.get("path") or "", "ruta_anterior": r.get("previous_path") or "",
        "programa": a.get("process") or "", "linea_comando": a.get("cmdline") or "",
        "sesion": " / ".join(s["label"] for s in sessions), "session_ids": [s["session_id"] for s in sessions],
        "evidencia": ctx.evidence_of(row), "sha256": r.get("sha256") or "", "hash_evento": row.get("event_hash") or "",
        "id_evento": row.get("event_id") or "",
    }


# ---------------------------------------------------------------- búsqueda de archivos
def _matches(q: str, b: dict) -> list[str]:
    a, r, d = b.get("actor") or {}, b.get("resource") or {}, b.get("data") or {}
    fields = [r.get("path"), r.get("previous_path"), d.get("source_path"), a.get("cmdline")]
    return [f for f in fields if f and q in f.lower()]


def _key(endpoint_id: str, path: str) -> tuple[str, str]:
    return endpoint_id, path.replace("/", "\\").lower()


def _cmd_target(cmd: str, q: str) -> str:
    """La ruta dentro de una línea de comando que contiene el texto buscado."""
    low = cmd.lower()
    i = low.find(q)
    for quoted in re.finditer(r'"([^"]*)"', cmd):
        if quoted.start() <= i < quoted.end():
            return quoted.group(1)
    start = cmd.rfind(" ", 0, i) + 1
    end = cmd.find(" ", i)
    return cmd[start:end if end >= 0 else None]


_COLS = ("SELECT id, event_id, endpoint_id, seq, ts, event_type, user, process, path, sha256,"
         " evidence_sha256, event_hash, body FROM events")
_NORM = "lower(replace(path,'/','\\'))"


def _norm(path: str) -> str:
    return path.replace("/", "\\").lower()


def _related(store, endpoint_id: str, paths: set[str], rounds: int = 5) -> list[dict]:
    """Todos los eventos de archivo de esas rutas y de las rutas a las que se movieron o de las que vinieron."""
    known, todo, out = set(), set(paths), {}
    for _ in range(rounds):
        todo -= known
        if not todo:
            break
        known |= todo
        batch = sorted(todo)[:400]
        todo = set()
        likes = " OR ".join(["lower(body) LIKE ?"] * len(batch))
        rows = store.q(f"{_COLS} WHERE endpoint_id=? AND (event_type LIKE 'FILE_%' OR event_type='DIRECTORY_CREATED')"
                       f" AND ({_NORM} IN ({','.join('?' * len(batch))}) OR {likes}) ORDER BY ts, id LIMIT 20000",
                       (endpoint_id, *batch, *(f"%{json.dumps(p)[1:-1]}%" for p in batch)))
        for row in rows:
            if row["id"] in out:
                continue
            body = json.loads(row["body"])
            r = body.get("resource") or {}
            linked = {_norm(x) for x in (r.get("path"), r.get("previous_path")) if x}
            if linked & known:                         # el LIKE es amplio: confirmar la ruta exacta
                row["body"] = body
                out[row["id"]] = row
                todo |= linked
    return list(out.values())


def search_files(store, q: str, tz, endpoint: str | None = None, limit: int = 20000) -> dict:
    """Agrupa por archivo todo lo que pasó con los archivos cuyo nombre, ruta o comando contiene `q`.

    Los renombres y movimientos unen el nombre viejo y el nuevo en un mismo archivo, aunque el texto
    buscado solo aparezca en uno de los dos.
    """
    q = q.strip().lower()
    if len(q) < 2:
        return {"query": q, "files": [], "events": 0, "truncated": False}
    where = ["(event_type LIKE 'FILE_%' OR event_type IN ('DIRECTORY_CREATED','PROCESS_STARTED'))"]
    params: list = []
    if q.isascii() and "\\" not in q and '"' not in q:
        where.append("body LIKE ?")  # filtro rápido; el exacto se hace abajo sobre los campos
        params.append(f"%{q}%")
    if endpoint:
        where.append("endpoint_id=?")
        params.append(endpoint)
    rows = store.q(f"{_COLS} WHERE {' AND '.join(where)} ORDER BY ts, id LIMIT ?", (*params, limit + 1))
    truncated = len(rows) > limit
    ctx = Context(store)

    matched, seeds = {}, {}
    for row in rows[:limit]:
        row["body"] = json.loads(row["body"])
        if _matches(q, row["body"]):
            matched[row["id"]] = row
            r = row["body"].get("resource") or {}
            for p in (r.get("path"), r.get("previous_path")):
                if p and row["event_type"] != "PROCESS_STARTED":
                    seeds.setdefault(row["endpoint_id"], set()).add(_norm(p))
    for endpoint_id, paths in seeds.items():
        for row in _related(store, endpoint_id, paths):
            matched.setdefault(row["id"], row)

    parent: dict = {}

    def find(k):
        while parent.setdefault(k, k) != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    hits = []
    for row in sorted(matched.values(), key=lambda r: (r["ts"], r["id"])):
        b = row["body"]
        r = b.get("resource") or {}
        if b["event_type"] == "PROCESS_STARTED":
            target = _cmd_target((b.get("actor") or {}).get("cmdline") or "", q) or "(línea de comando)"
            key = _key(row["endpoint_id"], target)
        else:
            key = _key(row["endpoint_id"], r.get("path") or "")
            if r.get("previous_path"):
                parent[find(_key(row["endpoint_id"], r["previous_path"]))] = find(key)
        hits.append((key, row))

    groups: dict = {}
    for key, row in hits:
        groups.setdefault(find(key), []).append(row)

    files = []
    for rows_ in groups.values():
        events = [human_row(r, ctx, tz) for r in rows_]
        last = rows_[-1]
        paths = []
        for e in events:
            for p in (e["ruta_anterior"], e["ruta"]):
                if p and p not in paths:
                    paths.append(p)
        if not paths:
            paths = [_cmd_target(rows_[0]["body"]["actor"].get("cmdline") or "", q)]
        estado = {"FILE_DELETED": "borrado"}.get(last["event_type"], "sin cambios posteriores registrados")
        files.append({
            "nombre": _name(paths[-1]) or paths[-1], "rutas": paths, "equipo": ctx.host(last["endpoint_id"]),
            "endpoint_id": last["endpoint_id"], "primero": events[0]["hora"], "ultimo": events[-1]["hora"],
            "ultimo_ts": last["ts"], "estado": estado,
            "usuarios": sorted({e["usuario"] for e in events if e["usuario"]}),
            "programas": sorted({e["programa"] for e in events if e["programa"]}),
            "sesiones": sorted({e["sesion"] for e in events if e["sesion"]}),
            "copias": sorted({e["evidencia"] for e in events if e["evidencia"]}),
            "eventos": events,
        })
    files.sort(key=lambda f: f["ultimo_ts"], reverse=True)
    return {"query": q, "files": files, "events": len(hits), "truncated": truncated, "zona_horaria": tz_name(tz)}


# ---------------------------------------------------------------- CSV
CSV_COLUMNS = [("hora", "Fecha y hora"), ("equipo", "Equipo"), ("usuario", "Usuario"), ("descripcion", "Qué pasó"),
               ("archivo", "Archivo"), ("ruta", "Ruta"), ("ruta_anterior", "Ruta anterior"), ("programa", "Programa"),
               ("linea_comando", "Línea de comando"), ("sesion", "Sesión remota en curso"),
               ("copia", "Copia en el informe"), ("tipo", "Tipo de evento"), ("sha256", "SHA-256 del archivo"),
               ("hash_evento", "Hash del evento (integridad)"), ("id_evento", "Id del evento")]


def _safe(cell):
    # nombres de archivo y comandos los controla quien usa el equipo: neutralizar fórmulas de Excel
    return "'" + cell if isinstance(cell, str) and cell[:1] in "=+-@\t\r" else cell


def csv_text(rows: list[dict], tz) -> str:
    buf = io.StringIO()
    buf.write("﻿")  # BOM: Excel en español abre bien tildes y eñes
    out = csv.writer(buf, delimiter=";")
    out.writerow([label + (f" ({tz_name(tz)})" if key == "hora" else "") for key, label in CSV_COLUMNS])
    for r in rows:
        out.writerow([_safe(r.get(key) or "") for key, _ in CSV_COLUMNS])
    return buf.getvalue()


# ---------------------------------------------------------------- informe ZIP
_CSS = """body{font:14px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;margin:24px;color:#16202c}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #dfe3e9;padding-bottom:4px}
.sub{color:#637083;margin:0 0 14px}table{border-collapse:collapse;width:100%;margin:6px 0 16px}
th,td{border-bottom:1px solid #dfe3e9;padding:5px 8px;text-align:left;vertical-align:top}
th{font-size:11px;text-transform:uppercase;color:#637083;background:#f4f5f7}
td.nw{white-space:nowrap}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.ses{color:#a15c00;font-weight:600}.box{background:#f4f5f7;border-radius:8px;padding:10px 14px;margin:10px 0}
dl{display:grid;grid-template-columns:200px 1fr;gap:3px 12px}dt{color:#637083}dd{margin:0}
@media print{body{margin:0}}"""


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""))


def report_html(title: str, criteria: list[tuple[str, str]], rows: list[dict], files: list[dict] | None,
                copies: dict, tz, generated_by: str, notes: list[str]) -> str:
    parts = [f"<!doctype html><html lang='es'><head><meta charset='utf-8'><title>{_e(title)}</title>"
             f"<style>{_CSS}</style></head><body>",
             f"<h1>{_e(title)}</h1><p class='sub'>Informe de auditoría generado por Watcher el "
             f"{_e(datetime.now(tz).strftime('%Y-%m-%d %H:%M:%S'))} ({_e(tz_name(tz))}) · por {_e(generated_by)}</p>",
             "<div class='box'><dl>"]
    for k, v in criteria:
        parts.append(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>")
    parts.append(f"<dt>Eventos incluidos</dt><dd>{len(rows)}</dd>"
                 f"<dt>Copias de archivos incluidas</dt><dd>{len(copies)} (carpeta «archivos»)</dd></dl></div>")
    if files:
        parts.append(f"<h2>Archivos encontrados ({len(files)})</h2><table><tr><th>Archivo</th><th>Equipo</th>"
                     "<th>Primera vez</th><th>Última vez</th><th>Quién / con qué</th><th>Sesión remota</th>"
                     "<th>Copia</th><th>Rutas</th></tr>")
        for f in files:
            copia = ", ".join(copies.get(s, "no incluida") for s in f["copias"]) or "sin copia"
            parts.append(
                f"<tr><td><b>{_e(f['nombre'])}</b><br><span class='sub'>{_e(f['estado'])}</span></td>"
                f"<td>{_e(f['equipo'])}</td><td class='nw'>{_e(f['primero'])}</td><td class='nw'>{_e(f['ultimo'])}</td>"
                f"<td>{_e(', '.join(f['usuarios']) or '—')}<br>{_e(', '.join(f['programas']))}</td>"
                f"<td class='ses'>{_e(' / '.join(f['sesiones']))}</td><td class='mono'>{_e(copia)}</td>"
                f"<td class='mono'>{'<br>'.join(_e(p) for p in f['rutas'])}</td></tr>")
        parts.append("</table>")
    parts.append(f"<h2>Qué pasó, en orden</h2><table><tr><th>Hora ({_e(tz_name(tz))})</th><th>Equipo</th>"
                 "<th>Qué pasó</th><th>Sesión remota en curso</th><th>Copia</th></tr>")
    for r in rows:
        parts.append(f"<tr><td class='nw'>{_e(r['hora'])}</td><td>{_e(r['equipo'])}</td><td>{_e(r['descripcion'])}</td>"
                     f"<td class='ses'>{_e(r['sesion'])}</td><td class='mono'>{_e(r.get('copia', ''))}</td></tr>")
    parts.append("</table><h2>Cómo leer este informe</h2><ul>")
    for n in notes:
        parts.append(f"<li>{_e(n)}</li>")
    parts.append("</ul></body></html>")
    return "".join(parts)


NOTES = [
    "La columna «Sesión remota en curso» indica que había una sesión abierta a esa hora en ese equipo. "
    "Es una coincidencia de horario: no prueba que esa persona hizo el cambio.",
    "El nombre que muestra TeamViewer lo escribe quien se conecta; lo que identifica la conexión es el ID.",
    "Watcher solo ve las carpetas que vigila. Un archivo abierto con Archivo → Abrir desde otra carpeta no deja rastro.",
    "Las copias de la carpeta «archivos» son las que guardó el agente en el momento del evento. "
    "Su SHA-256 está en manifiesto.txt y en eventos.csv.",
    "eventos.csv se abre con Excel. El hash de cada evento permite comprobar que el registro no fue alterado.",
]


def build_zip(store, ctx: Context, title: str, criteria: list[tuple[str, str]], rows: list[dict],
              files: list[dict] | None, tz, who: str) -> tuple[bytes, list[str]]:
    """Devuelve el ZIP y la lista de SHA-256 de evidencias incluidas (para el registro de accesos)."""
    buf = io.BytesIO()
    copies: dict[str, str] = {}
    manifest: list[tuple[str, str, int]] = []
    budget = MAX_REPORT_EVIDENCE_BYTES
    skipped = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for r in rows:
            sha = r.get("evidencia")
            if not sha or sha in copies:
                continue
            size = ctx.evidence.get(sha) or 0
            if size > budget:
                skipped += 1
                continue
            stamp = r["hora"].replace("-", "").replace(":", "").replace(" ", "-")
            name = f"archivos/{stamp}_{sha[:8]}_" + _UNSAFE.sub("_", r["archivo"] or "archivo")
            try:
                z.write(store.evidence_path(sha), name)
            except OSError:
                continue
            budget -= size
            copies[sha] = name.split("/", 1)[1]
            manifest.append((name, sha, size))
        for r in rows:
            r["copia"] = copies.get(r.get("evidencia") or "", "")
        notes = list(NOTES)
        if skipped:
            notes.append(f"{skipped} copias no se incluyeron porque el informe superaba "
                         f"{MAX_REPORT_EVIDENCE_BYTES // (1024 * 1024)} MB; descárguelas desde «Evidencias».")
        page = report_html(title, criteria, rows, files, copies, tz, who, notes).encode("utf-8")
        table = csv_text(rows, tz).encode("utf-8")
        z.writestr("informe.html", page)
        z.writestr("eventos.csv", table)
        lines = [f"Watcher · manifiesto del informe «{title}»", f"Generado: {datetime.now(timezone.utc).isoformat()}",
                 f"Eventos: {len(rows)}", "",
                 f"{hashlib.sha256(page).hexdigest()}  informe.html",
                 f"{hashlib.sha256(table).hexdigest()}  eventos.csv"]
        lines += [f"{sha}  {name}  ({size} bytes)" for name, sha, size in manifest]
        z.writestr("manifiesto.txt", "\n".join(lines) + "\n")
    return buf.getvalue(), list(copies)


def stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime())
