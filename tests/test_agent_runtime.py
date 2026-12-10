"""Ciclo de vida del agente sin red: latido independiente de la entrega y parada limpia pedida."""
import json
import threading
import time

from watcher.agent import cli
from watcher.agent.core import Agent
from watcher.agent.spool import Spool


class FakeRepository:
    """Repositorio que acepta latidos pero rechaza toda entrega (como el 500 de evidencias en Windows)."""

    def __init__(self):
        self.heartbeats = 0
        self.base = "http://fake"

    def request(self, method, path, **_kw):
        if path == "/api/v1/heartbeat":
            self.heartbeats += 1
            return 200, {}
        if path == "/api/v1/agent/head":
            return 200, {}
        return 500, {}


def make_agent(tmp_path) -> Agent:
    (tmp_path / "credentials.json").write_text(json.dumps(
        {"endpoint_id": "ep-test", "api_key": "k", "server_url": "http://127.0.0.1:9"}), encoding="utf-8")
    (tmp_path / "config.toml").write_text(
        "[agent]\nheartbeat_interval = 0.2\nsend_interval = 0.5\n"
        "[processes]\nenabled = false\n[files]\nenabled = false\n[sessions]\nenabled = false\n"
        "[windows_eventlog]\nenabled = false\n", encoding="utf-8")
    agent = Agent(tmp_path)
    agent.client = FakeRepository()
    return agent


def test_heartbeat_keeps_going_while_delivery_fails(tmp_path):
    agent = make_agent(tmp_path)
    runner = threading.Thread(target=agent.run, daemon=True)
    runner.start()
    try:
        time.sleep(3)
        # Con el latido dentro del bucle de entrega, el backoff (0.5 s * 2^n) dejaba ~3 latidos en 3 s
        # y en producción huecos de 60 s > timeout de 45 s del repositorio.
        assert agent.client.heartbeats >= 8
        assert agent.connected is True
        assert "HTTP 500" in (agent.last_send_error or "")
    finally:
        agent.request_stop("test")
        runner.join(10)


def test_stop_command_stops_cleanly(tmp_path):
    agent = make_agent(tmp_path)
    runner = threading.Thread(target=agent.run, daemon=True)
    runner.start()
    time.sleep(1)
    assert cli.main(["--home", str(tmp_path), "stop", "--wait", "10"]) == 0
    runner.join(5)
    assert not runner.is_alive()
    events = Spool(tmp_path / "data" / "spool.db").pending(1000)
    stopped = [e for e in events if e["event_type"] == "AGENT_STOPPED"]
    assert stopped and stopped[-1]["data"]["reason"].startswith("local_cli:")
    status = json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))
    assert status["state"] == "STOPPED"


def test_stale_stop_request_does_not_stop_next_start(tmp_path):
    agent = make_agent(tmp_path)
    agent.spool.kv_set("stop_request", "local_cli:old")   # pedido que quedó sin agente corriendo
    runner = threading.Thread(target=agent.run, daemon=True)
    runner.start()
    try:
        time.sleep(2)
        assert runner.is_alive()
    finally:
        agent.request_stop("test")
        runner.join(10)


def test_recover_requeues_old_spool_under_new_identity(tmp_path):
    """Tras re-enrolar, la cola vieja (otro endpoint_id) se reencola y el repositorio la acepta."""
    from fastapi.testclient import TestClient

    from watcher.server.app import create_app

    # cola vieja: eventos encadenados con el endpoint anterior, más una evidencia pendiente
    backup = tmp_path / "backup"
    old = Spool(backup / "data" / "spool.db")
    for i in range(5):
        old.append({"event_id": f"old-{i}", "endpoint_id": "ep-old", "timestamp": "2026-11-24T21:00:0%d.000Z" % i,
                    "event_type": "FILE_CREATED", "resource": {"path": f"C:/x{i}"}, "data": {}})
    (backup / "data" / "staging").mkdir()
    (backup / "data" / "staging" / ("a" * 64)).write_bytes(b"evidence")
    old.evidence_enqueue("a" * 64, 8)
    old.close()

    app = create_app(tmp_path / "srv", monitor=False)
    client = TestClient(app)
    creds = client.post("/api/v1/enroll", headers={"X-Enroll-Token": app.state.store.secrets["enroll_token"]},
                        json={"hostname": "pc", "platform": "win32"}).json()
    home = tmp_path / "agent"
    home.mkdir()
    (home / "credentials.json").write_text(json.dumps(
        {"endpoint_id": creds["endpoint_id"], "api_key": creds["api_key"], "server_url": "http://x"}), encoding="utf-8")

    assert cli.main(["--home", str(home), "recover", str(backup)]) == 0
    assert cli.main(["--home", str(home), "recover", str(backup)]) == 1   # no se importa dos veces

    spool = Spool(home / "data" / "spool.db")
    events = spool.pending(100)
    assert [e["event_type"] for e in events] == ["SPOOL_RECOVERED"] + ["FILE_CREATED"] * 5
    assert events[0]["data"]["events"] == 5 and events[0]["data"]["from_endpoint_ids"] == ["ep-old"]
    assert all(e["endpoint_id"] == creds["endpoint_id"] for e in events)
    assert events[1]["recovered"]["from_endpoint_id"] == "ep-old" and events[1]["recovered"]["original_seq"] == 1
    assert spool.evidence_pending() == ["a" * 64] and (home / "data" / "staging" / ("a" * 64)).exists()

    r = client.post("/api/v1/events", json={"events": events},
                    headers={"Authorization": f"Bearer {creds['api_key']}"})
    assert r.status_code == 200 and r.json()["accepted"] == 6


def test_recover_refuses_while_agent_runs(tmp_path):
    import os
    (tmp_path / "credentials.json").write_text(json.dumps(
        {"endpoint_id": "ep-new", "api_key": "k", "server_url": "http://x"}), encoding="utf-8")
    (tmp_path / "status.json").write_text(json.dumps({"state": "ACTIVE", "pid": os.getpid()}), encoding="utf-8")
    Spool(tmp_path / "old" / "spool.db").close()
    assert cli.main(["--home", str(tmp_path), "recover", str(tmp_path / "old")]) == 1


def test_agent_children_and_grandchildren_are_not_audited(tmp_path):
    """wevtutil (hijo del agente) y el conhost que Windows le abre (nieto) no son actividad del equipo."""
    import os

    from watcher.agent.procinfo import emit_process, mark_own
    agent = make_agent(tmp_path)
    before = agent.spool.count
    common = dict(user="NT AUTHORITY\\SYSTEM", args=None, cmdline=None)
    assert emit_process(agent, name="wevtutil.exe", exe=None, pid=9001, ppid=os.getpid(), parent="python.exe",
                        **common) is None
    assert emit_process(agent, name="conhost.exe", exe=None, pid=9002, ppid=9001, parent="wevtutil.exe",
                        **common) is None
    mark_own(agent, 9100)   # registrado al lanzarlo: su conhost se descarta aunque se vea primero
    assert emit_process(agent, name="conhost.exe", exe=None, pid=9101, ppid=9100, parent="wevtutil.exe",
                        **common) is None
    assert agent.spool.count == before
    emit_process(agent, name="notepad.exe", exe=None, pid=9200, ppid=1, parent="explorer.exe", **common)
    assert agent.spool.count == before + 1
