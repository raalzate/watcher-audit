"""Gestión desde el dashboard sin comandos: retirar equipos, pausar todo, empezar de cero y el login."""
# ruff: noqa: F811  (ctx es un fixture importado de test_server)
import hashlib
import json
import threading

from test_agent_runtime import make_agent
from test_server import ctx, login, make  # noqa: F401  (ctx es un fixture)

from watcher.agent import retire
from watcher.agent.spool import Spool
from watcher.common.chain import GENESIS

BEAT = {"state": "ACTIVE", "enabled": True, "agent_time": "2026-12-14T00:00:00.000Z", "version": "t"}


def alerts(store, kind):
    return store.q("SELECT * FROM alerts WHERE kind=?", (kind,))


# ---------------------------------------------------------------- retirar equipo
def test_retire_reaches_agent_and_endpoint_leaves_the_list(ctx):
    client, store, ep, auth = ctx
    login(client, store)
    assert "retire" not in client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()
    assert client.post(f"/api/endpoints/{ep}/retire", json={"purge": True}).status_code == 200
    assert client.get("/api/endpoints").json()[0]["state"] == "RETIRING"
    order = client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()["retire"]
    assert order["purge"] is True and order["by"] == "admin"

    retired = make(ep, 1, etype="AGENT_RETIRED")
    retired[0]["data"] = {"by": "dashboard:admin"}
    from watcher.common.chain import seal
    seal(retired[0], GENESIS)
    stopped = make(ep, 1, 2, retired[0]["integrity"]["event_hash"], etype="AGENT_STOPPED")
    stopped[0]["data"] = {"reason": "retired:dashboard:admin"}
    seal(stopped[0], retired[0]["integrity"]["event_hash"])
    assert client.post("/api/v1/events", json={"events": retired + stopped}, headers=auth).status_code == 200

    row = client.get("/api/endpoints").json()[0]
    assert row["state"] == "RETIRED" and row["retired_at"]
    assert client.get("/api/overview").json()["endpoints"] == 0
    # detenerse para desinstalarse no es una alerta abierta, y perder el latido tampoco
    assert all(a["severity"] == "info" for a in alerts(store, "AGENT_STOPPED"))
    store.x("UPDATE endpoints SET last_seen=0 WHERE id=?", (ep,))
    store.monitor_tick(45)
    assert not alerts(store, "AGENT_DISCONNECTED")
    assert client.post(f"/api/endpoints/{ep}/retire", json={}).status_code == 409
    actions = [a["action"] for a in client.get("/api/access-log").json()["admin"]]
    assert "ENDPOINT_RETIRE" in actions


def test_retire_can_be_cancelled_or_forced(ctx):
    client, store, ep, auth = ctx
    login(client, store)
    client.post(f"/api/endpoints/{ep}/retire", json={})
    client.post(f"/api/endpoints/{ep}/retire", json={"action": "cancel"})
    assert "retire" not in client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()
    assert client.get("/api/endpoints").json()[0]["state"] != "RETIRING"
    # equipo que ya no existe: sale de la lista sin esperar al agente
    client.post(f"/api/endpoints/{ep}/retire", json={"action": "forget"})
    assert client.get("/api/endpoints").json()[0]["state"] == "RETIRED"


def test_pause_and_resume_all(ctx):
    client, store, _ep, auth = ctx
    login(client, store)
    assert client.post("/api/audit-all", json={"enabled": False}).json()["endpoints"] == 1
    assert client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()["desired_enabled"] is False
    client.post("/api/audit-all", json={"enabled": True})
    assert client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()["desired_enabled"] is True


# ---------------------------------------------------------------- empezar de cero
def _fill(client, store, ep, auth):
    events = make(ep, 3)
    assert client.post("/api/v1/events", json={"events": events}, headers=auth).status_code == 200
    data = b"contenido"
    sha = hashlib.sha256(data).hexdigest()
    assert client.put(f"/api/v1/evidence/{sha}", content=data, headers=auth).status_code == 201
    login(client, store)
    client.post(f"/api/endpoints/{ep}/config", json={"settings": {"files": {"watch_paths": ["C:/a"]}}})
    client.post(f"/api/endpoints/{ep}/config", json={"settings": {"files": {"watch_paths": ["C:/b"]}}})
    return events, sha


def test_reset_archives_and_agents_keep_working(ctx):
    client, store, ep, auth = ctx
    events, _sha = _fill(client, store, ep, auth)
    old_rev = store.desired_config(ep)["rev"]

    r = client.post("/api/repository/reset", json={"password": store.admin_password(), "confirm": "borrar"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mode"] == "archive" and body["previous"]["events"] == 3 and body["endpoints_kept"] == 1
    assert store.stats() == {"events": 0, "evidence": 0, "evidence_bytes": 0, "endpoints": 1}
    archive = store.dir / "archivo" / body["archive"]
    assert (archive / "audit.db").exists() and (archive / "evidence").is_dir()
    assert json.loads((archive / "manifiesto.json").read_text())["events"] == 3

    # mismo agente, misma clave; la configuración vigente sigue y con un número mayor al que ya aplicó
    beat = client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()
    assert beat["config"] == {"files": {"watch_paths": ["C:/b"]}} and beat["config_rev"] > old_rev
    # el agente sigue numerando: se le pide reencadenar, sin alerta de cadena rota
    nxt = make(ep, 1, 4, events[-1]["integrity"]["event_hash"])
    r = client.post("/api/v1/events", json={"events": nxt}, headers=auth)
    assert r.status_code == 409 and r.json()["head"] == {"seq": 0, "hash": GENESIS}
    assert not alerts(store, "CHAIN_BREAK")
    resync = make(ep, 1, etype="CHAIN_RESYNC")
    resync += make(ep, 1, 2, resync[0]["integrity"]["event_hash"])
    assert client.post("/api/v1/events", json={"events": resync}, headers=auth).status_code == 200
    assert [a["severity"] for a in alerts(store, "CHAIN_RESYNC")] == ["info"]
    # una ruptura posterior sí alerta
    client.post("/api/v1/events", json={"events": make(ep, 1, 9, "x" * 64)}, headers=auth)
    assert alerts(store, "CHAIN_BREAK")
    assert [a["action"] for a in client.get("/api/access-log").json()["admin"]][0] == "REPOSITORY_RESET"

    # la copia archivada se lista y se borra desde la web
    listed = client.get("/api/repository").json()["archives"]
    assert listed[0]["name"] == body["archive"] and listed[0]["events"] == 3
    assert client.post(f"/api/repository/archives/{body['archive']}/delete",
                       json={"password": "mal"}).status_code == 403
    assert client.post(f"/api/repository/archives/{body['archive']}/delete",
                       json={"password": store.admin_password()}).status_code == 200
    assert not archive.exists() and client.get("/api/repository").json()["archives"] == []
    assert client.post("/api/repository/archives/..%2F..%2Fetc/delete",
                       json={"password": store.admin_password()}).status_code == 404


def test_reset_delete_mode_and_its_guards(ctx):
    client, store, ep, auth = ctx
    _fill(client, store, ep, auth)
    r = client.post("/api/repository/reset", json={"password": "mal", "confirm": "BORRAR"})
    assert r.status_code == 403 and r.json()["attempts_left"] == 9
    assert client.post("/api/repository/reset", json={"password": store.admin_password(),
                                                      "confirm": "si"}).status_code == 400
    assert store.stats()["events"] == 3
    r = client.post("/api/repository/reset", json={"password": store.admin_password(), "confirm": "BORRAR",
                                                   "mode": "delete", "retire_all": True, "purge_endpoints": True})
    assert r.status_code == 200 and r.json()["archive"] is None and r.json()["retiring"] == 1
    assert not (store.dir / "archivo").exists() and store.stats()["evidence"] == 0
    assert client.post("/api/v1/heartbeat", json=BEAT, headers=auth).json()["retire"]["purge"] is True


# ---------------------------------------------------------------- login
def test_login_reports_attempts_left_and_wait(ctx):
    client, store, *_ = ctx
    r = client.post("/api/login", json={"password": "x"})
    assert r.status_code == 401 and r.json()["attempts_left"] == 9
    for _ in range(8):
        client.post("/api/login", json={"password": "x"})
    r = client.post("/api/login", json={"password": "x"})
    assert r.status_code == 429 and 290 <= r.json()["retry_after"] <= 301
    assert r.headers["Retry-After"] == str(r.json()["retry_after"])
    r = client.post("/api/login", json={"password": store.admin_password()})
    assert r.status_code == 429   # bloqueado también con la contraseña correcta


# ---------------------------------------------------------------- el agente
class RetiringRepository:
    base = "http://fake"

    def __init__(self, purge):
        self.purge = purge
        self.events = []

    def request(self, method, path, body=None, **_kw):
        if path == "/api/v1/heartbeat":
            return 200, {"retire": {"purge": self.purge, "by": "admin", "requested_at": "t"}}
        if path == "/api/v1/events":
            self.events += body["events"]
            return 200, {"head": {"seq": body["events"][-1]["seq"]}}
        return 200, {}


def _run_retire(tmp_path, monkeypatch, purge):
    monkeypatch.setattr(retire, "MAC_PLIST", tmp_path / "no-instalado.plist")
    monkeypatch.setattr(retire.sys, "platform", "linux")
    home = tmp_path / "home"
    home.mkdir()
    agent = make_agent(home)
    agent.client = RetiringRepository(purge)
    runner = threading.Thread(target=agent.run, daemon=True)
    runner.start()
    runner.join(15)
    assert not runner.is_alive()
    return home, agent


def test_agent_retires_itself_and_keeps_its_queue(tmp_path, monkeypatch):
    home, agent = _run_retire(tmp_path, monkeypatch, purge=False)
    types = [e["event_type"] for e in agent.client.events]
    assert "AGENT_RETIRED" in types and types[-1] == "AGENT_STOPPED"
    assert agent.client.events[-1]["data"]["reason"] == "retired:dashboard:admin"
    assert "AUDIT_STOPPED" not in types
    assert not (home / "credentials.json").exists() and (home / "credentials.retired.json").exists()
    assert (home / "RETIRED.txt").exists()
    aside = list(home.glob("data.retired-*"))
    assert aside and Spool(aside[0] / "spool.db").count == 0   # todo entregado
    # no vuelve a arrancar con la identidad retirada
    from watcher.agent.core import Agent, NotEnrolled
    try:
        Agent(home)
        raise AssertionError("should not start")
    except NotEnrolled:
        pass


def test_agent_retire_with_purge_deletes_local_data(tmp_path, monkeypatch):
    home, _ = _run_retire(tmp_path, monkeypatch, purge=True)
    assert not home.exists()
