"""Configuración remota: validación, aplicación en vivo en el agente y entrega por el latido."""
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from watcher.agent.core import Agent
from watcher.agent.sources import files as files_mod
from watcher.common import remote_config
from watcher.server.app import create_app


# ----------------------------------------------------------------------------- validación
def test_validate_cleans_values_and_explains_errors_in_spanish():
    clean, errors = remote_config.validate({
        "files": {"watch_paths": "C:\\Intelect\nC:\\Users\\*\\Desktop\n\nC:\\Intelect", "removable_drives": True},
        "capture": {"extensions": "xcal, .TRM ,pdf", "max_mb": 40},
    })
    assert errors == []
    assert clean["files"]["watch_paths"] == ["C:/Intelect", "C:/Users/*/Desktop"]   # sin duplicados
    assert clean["capture"]["extensions"] == [".xcal", ".trm", ".pdf"]
    assert remote_config.validate({}) == ({}, [])                                   # vacío = config local

    _, errors = remote_config.validate({
        "files": {"watch_paths": ["Escritorio"]}, "capture": {"max_mb": 500, "extensions": ["../x"]},
        "agent": {"server_url": "https://otro"}, "processes": {"enabled": "si"}})
    text = " | ".join(errors)
    assert "Carpetas vigiladas: use rutas completas" in text
    assert "Tamaño máximo de cada copia: escriba un número de 1 a 100" in text
    assert "Tipos de archivo a copiar" in text
    assert "«agent» no se puede configurar" in text                                # el servidor no se cambia a distancia
    assert "Programas abiertos: debe ser sí o no." in text
    assert remote_config.validate({"files": {"watch_paths": []}})[1] == ["Carpetas vigiladas: indique al menos una carpeta."]


# ----------------------------------------------------------------------------- agente
def make_agent(home, watch):
    home.mkdir(parents=True, exist_ok=True)
    (home / "credentials.json").write_text(json.dumps(
        {"endpoint_id": "ep-test", "api_key": "k", "server_url": "http://127.0.0.1:9"}), encoding="utf-8")
    (home / "config.toml").write_text(
        f"[files]\nwatch_paths = [{json.dumps(str(watch))}]\nrescan_interval = 3600\n"
        "[processes]\nenabled = false\n[sessions]\nenabled = false\n[windows_eventlog]\nenabled = false\n",
        encoding="utf-8")
    return Agent(home)


def events(agent, etype):
    bodies = [json.loads(r[0]) for r in agent.spool.db.execute("SELECT body FROM events ORDER BY seq")]
    return [b for b in bodies if b["event_type"] == etype]


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    monkeypatch.setattr(files_mod, "removable_drives", lambda: [])
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    ag = make_agent(tmp_path / "home", tmp_path / "a")
    ag.activate("test")
    yield ag, tmp_path
    ag.deactivate("test", announce=False)


def test_agent_applies_dashboard_config_live_and_reports_it(agent):
    ag, tmp = agent
    assert ag.config_report()["watching"] == [str(tmp / "a")]
    ag.receive_remote_config(7, {"files": {"watch_paths": [str(tmp / "b")]}, "capture": {"extensions": ["xcal"]}})
    assert ag.spool.kv_get("config_pending") == "7"
    assert ag.config_report()["config_rev"] == 0                # todavía no aplicada
    ag.reload_config("dashboard", 7)
    report = ag.config_report()
    assert report["config_rev"] == 7 and report["watching"] == [str(tmp / "b")]
    assert report["config"]["capture"]["extensions"] == [".xcal"]
    changed = events(ag, "CONFIG_CHANGED")[-1]["data"]
    assert changed["by"] == "dashboard" and changed["rev"] == 7
    assert any(c.startswith("Carpetas vigiladas:") for c in changed["changes"])
    # sobrevive a un reinicio del agente: tiene prioridad sobre config.toml
    again = Agent(ag.home)
    assert again.cfg["files"]["watch_paths"] == [str(tmp / "b").replace("\\", "/")]
    # configuración vacía = volver a la del equipo
    ag.receive_remote_config(8, {})
    ag.reload_config("dashboard", 8)
    assert ag.config_report()["watching"] == [str(tmp / "a")]


def test_agent_rejects_invalid_config_once_and_keeps_watching(agent):
    ag, tmp = agent
    ag.receive_remote_config(3, {"files": {"watch_paths": ["relativa"]}})
    assert events(ag, "CONFIG_REJECTED")[-1]["data"]["errors"][0].startswith("Carpetas vigiladas")
    assert ag.spool.kv_get("config_rev") == "3" and not ag.spool.kv_get("config_pending")
    assert not (ag.home / Agent.REMOTE_CONFIG).exists()
    assert ag.config_report()["watching"] == [str(tmp / "a")]


# ----------------------------------------------------------------------------- servidor
@pytest.fixture()
def server(tmp_path, monkeypatch):
    monkeypatch.delenv("WATCHER_ADMIN_PASSWORD", raising=False)
    app = create_app(tmp_path, monitor=False)
    store = app.state.store
    client = TestClient(app)
    eps = []
    for host in ("TALLER-1", "TALLER-2"):
        creds = client.post("/api/v1/enroll", headers={"X-Enroll-Token": store.secrets["enroll_token"]},
                            json={"hostname": host, "platform": "win32"}).json()
        eps.append((creds["endpoint_id"], {"Authorization": f"Bearer {creds['api_key']}"}))
    assert client.post("/api/login", json={"password": "1234568"}).status_code == 200
    return client, store, eps


def beat(client, auth, rev=0):
    return client.post("/api/v1/heartbeat", headers=auth, json={
        "state": "ACTIVE", "enabled": True, "version": "t",
        "detail": {"config_rev": rev, "config": {"files": {"watch_paths": ["C:/x"]}}, "watching": ["C:\\x"]}}).json()


def test_dashboard_pushes_config_through_heartbeat(server):
    client, store, [(ep, auth), (ep2, auth2)] = server
    assert "config_rev" not in beat(client, auth)               # sin configuración remota: nada que aplicar

    bad = client.post(f"/api/endpoints/{ep}/config", json={"settings": {"capture": {"max_mb": 0}}})
    assert bad.status_code == 422 and bad.json()["errors"] == ["Tamaño máximo de cada copia: escriba un número de 1 a 100 (MB)."]

    ok = client.post(f"/api/endpoints/{ep}/config", json={"settings": {"files": {"watch_paths": ["C:\\Intelect"]}}})
    rev = ok.json()["revs"][ep]
    cfg = client.get(f"/api/endpoints/{ep}/config").json()
    assert cfg["pending"] is True and cfg["desired"]["settings"] == {"files": {"watch_paths": ["C:/Intelect"]}}
    assert cfg["watching"] == ["C:\\x"]
    resp = beat(client, auth)
    assert resp["config_rev"] == rev and resp["config"] == {"files": {"watch_paths": ["C:/Intelect"]}}
    beat(client, auth, rev)                                     # el agente informa que ya la aplicó
    assert client.get(f"/api/endpoints/{ep}/config").json()["pending"] is False
    listed = {e["id"]: e for e in client.get("/api/endpoints").json()}
    assert listed[ep]["config_desired_rev"] == listed[ep]["config_applied_rev"] == rev
    assert "config_rev" not in beat(client, auth2)              # el otro equipo no cambia

    every = client.post(f"/api/endpoints/{ep}/config", json={"settings": {"processes": {"enabled": False}}, "all": True})
    assert every.json()["endpoints"] == 2 and beat(client, auth2)["config"] == {"processes": {"enabled": False}}
    reset = client.post(f"/api/endpoints/{ep}/config", json={"settings": {}})
    assert beat(client, auth)["config"] == {} and reset.json()["revs"][ep] > rev

    actions = [r["action"] for r in store.q("SELECT action FROM admin_actions ORDER BY rowid")]
    assert actions.count("CONFIG_PUSH") == 2 and "CONFIG_RESET" in actions
    with pytest.raises(sqlite3.DatabaseError):                  # el historial no se puede reescribir
        store.db.execute("UPDATE endpoint_config SET settings='{}'")
    assert client.get("/api/endpoints/no-existe/config").status_code == 404


def test_huge_heartbeat_detail_stays_valid_json(server):
    client, _, [(ep, auth), _] = server
    client.post("/api/v1/heartbeat", headers=auth, json={
        "state": "ACTIVE", "enabled": True, "detail": {"sources": ["files"], "watching": ["C:/" + "x" * 200] * 400}})
    e = next(e for e in client.get("/api/endpoints").json() if e["id"] == ep)
    assert e["detail"]["sources"] == ["files"] and e["detail"]["truncated"] is True
