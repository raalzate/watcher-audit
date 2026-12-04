"""Informes para personas: contraseña por defecto, buscador de archivos, informe ZIP y CSV en español."""
import hashlib
import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from watcher.common.chain import GENESIS, seal
from watcher.server import cli
from watcher.server.app import create_app

CAL = b"calibracion del motor"
CAL_SHA = hashlib.sha256(CAL).hexdigest()
TV = {"session_id": "teamviewer-abc", "provider": "TeamViewer", "remote_host": "286966485",
      "partner_name": "Donald Trump", "detection": "connections_incoming_log"}


@pytest.fixture()
def ctx(tmp_path, monkeypatch):
    monkeypatch.delenv("WATCHER_ADMIN_PASSWORD", raising=False)
    app = create_app(tmp_path, monitor=False)
    store = app.state.store
    client = TestClient(app)
    creds = client.post("/api/v1/enroll", headers={"X-Enroll-Token": store.secrets["enroll_token"]},
                        json={"hostname": "TALLER-1", "platform": "win32"}).json()
    auth = {"Authorization": f"Bearer {creds['api_key']}"}
    ep = creds["endpoint_id"]
    spec = [
        ("REMOTE_SESSION_STARTED", "2026-12-03T19:20:00.000Z", None, None, TV),
        ("FILE_CREATED", "2026-12-03T19:25:00.000Z", {"user": "Usuario", "process": "Calterm.exe"},
         {"path": "C:\\Users\\Usuario\\Desktop\\viejo.xcal", "sha256": CAL_SHA}, {}),
        ("FILE_RENAMED", "2026-12-03T19:26:00.000Z", None,
         {"path": "C:\\Users\\Usuario\\Desktop\\RR10221.ZD_Zoomlion.xcal",
          "previous_path": "C:\\Users\\Usuario\\Desktop\\viejo.xcal"}, {}),
        ("REMOTE_SESSION_ENDED", "2026-12-03T19:40:00.000Z", None, None, TV),
        ("FILE_CREATED", "2026-12-03T20:00:00.000Z", None, {"path": "C:\\Users\\Usuario\\Desktop\\=cmd|x.txt"}, {}),
        ("FILE_CREATED", "2026-12-03T20:01:00.000Z", None,
         {"path": "C:\\Users\\Usuario\\Desktop\\<script>alert(1)</script>.xcal"}, {}),
    ]
    events, prev = [], GENESIS
    for seq, (etype, ts, actor, resource, data) in enumerate(spec, start=1):
        ev = {"event_id": f"e{seq}", "endpoint_id": ep, "seq": seq, "timestamp": ts, "event_type": etype,
              "actor": actor, "resource": resource, "data": data or {}}
        if resource and resource.get("sha256") == CAL_SHA:
            ev["evidence"] = {"captured": True, "repository_reference": CAL_SHA}
        seal(ev, prev)
        prev = ev["integrity"]["event_hash"]
        events.append(ev)
    assert client.post("/api/v1/events", json={"events": events}, headers=auth).status_code == 200
    assert client.put(f"/api/v1/evidence/{CAL_SHA}", content=CAL, headers=auth).status_code == 201
    return client, store, tmp_path


def login(client, password="1234568"):
    return client.post("/api/login", json={"password": password}).status_code


def test_default_password_and_change_without_restart(ctx):
    client, store, data = ctx
    assert store.secrets["admin_password"] == "1234568"
    assert login(client) == 200
    assert cli.main(["--data", str(data), "set-password", "otra-clave"]) == 0
    assert login(client) == 401                       # rige al siguiente login, sin reiniciar
    assert login(client, "otra-clave") == 200
    assert store.q("SELECT 1 FROM admin_actions WHERE action='PASSWORD_CHANGED'")


def test_search_groups_renames_and_shows_session_and_copy(ctx):
    client, *_ = ctx
    login(client)
    r = client.get("/api/files/search?q=zoomlion&tz=300").json()   # Colombia, UTC-5
    assert len(r["files"]) == 1
    f = r["files"][0]
    assert f["nombre"] == "RR10221.ZD_Zoomlion.xcal"
    assert f["rutas"] == ["C:\\Users\\Usuario\\Desktop\\viejo.xcal",
                          "C:\\Users\\Usuario\\Desktop\\RR10221.ZD_Zoomlion.xcal"]
    assert f["copias"] == [CAL_SHA] and f["equipo"] == "TALLER-1" and f["usuarios"] == ["Usuario"]
    assert f["sesiones"] == ["TeamViewer · ID 286966485 (Donald Trump)"]
    assert [e["descripcion"] for e in f["eventos"]] == [
        "Usuario creó «viejo.xcal» en C:\\Users\\Usuario\\Desktop con Calterm.exe",
        "Se renombró «viejo.xcal» a «RR10221.ZD_Zoomlion.xcal»"]
    assert f["primero"] == "2026-12-03 14:25:00"     # hora local, no UTC
    assert len(client.get("/api/files/search?q=.xcal").json()["files"]) == 2
    assert client.get("/api/files/search?q=no-existe").json()["files"] == []
    assert client.get("/api/files/search?q=x").status_code == 200  # consultas cortas: vacío, no error


def test_report_zip_has_readable_report_copies_and_manifest(ctx):
    client, store, _ = ctx
    login(client)
    r = client.get("/api/report?q=xcal&tz=300")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.content))
    names = z.namelist()
    assert {"informe.html", "eventos.csv", "manifiesto.txt"} <= set(names)
    copies = [n for n in names if n.startswith("archivos/")]
    assert len(copies) == 1 and z.read(copies[0]) == CAL
    page = z.read("informe.html").decode()
    assert "Se renombró «viejo.xcal» a «RR10221.ZD_Zoomlion.xcal»" in page
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page   # nombres escapados
    assert CAL_SHA in z.read("manifiesto.txt").decode()
    assert store.q("SELECT 1 FROM evidence_access WHERE action='DOWNLOAD_IN_REPORT' AND sha256=?", (CAL_SHA,))
    assert store.q("SELECT 1 FROM admin_actions WHERE action='REPORT'")


def test_session_report_covers_only_the_session_window(ctx):
    client, *_ = ctx
    login(client)
    r = client.get("/api/report?session=teamviewer-abc&format=csv&tz=300")
    lines = r.content.decode("utf-8-sig").strip().splitlines()
    assert len(lines) == 1 + 4                          # cabecera + inicio, creación, renombre, fin
    assert "Empieza una sesión remota de TeamViewer · ID 286966485 (Donald Trump)" in lines[1]
    assert client.get("/api/report?session=no-existe").status_code == 404


def test_csv_export_is_spanish_local_time_and_formula_safe(ctx):
    client, *_ = ctx
    login(client)
    raw = client.get("/api/export?format=csv&tz=300").content
    assert raw.startswith("\ufeff".encode())               # BOM para Excel
    text = raw.decode("utf-8-sig")
    header = text.splitlines()[0].split(";")
    assert header[0] == "Fecha y hora (UTC-05:00)" and "Qué pasó" in header
    assert "2026-12-03 14:25:00" in text
    assert ";'=cmd|x.txt;" in text and ";=cmd|x.txt;" not in text   # el nombre no se ejecuta como fórmula
