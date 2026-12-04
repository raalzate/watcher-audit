"""Rutas vigiladas: carpetas agregadas despues, unidades USB y extensiones de calibracion."""
import json
import os

from watcher.agent.config import DEFAULTS
from watcher.agent.core import Agent
from watcher.agent.sources import files as files_mod
from watcher.agent.sources.files import FileSource


def make_agent(home, watch: list[str]) -> Agent:
    home.mkdir(parents=True, exist_ok=True)
    (home / "credentials.json").write_text(json.dumps(
        {"endpoint_id": "ep-test", "api_key": "k", "server_url": "http://127.0.0.1:9"}), encoding="utf-8")
    paths = ", ".join(json.dumps(str(p)) for p in watch)
    (home / "config.toml").write_text(
        f"[files]\nwatch_paths = [{paths}]\nrescan_interval = 3600\n"
        "[processes]\nenabled = false\n[sessions]\nenabled = false\n[windows_eventlog]\nenabled = false\n",
        encoding="utf-8")
    return Agent(home)


def recorder(agent):
    seen = []
    original = agent.emit

    def emit(event_type, **kw):
        seen.append((event_type, kw))
        return original(event_type, **kw)

    agent.emit = emit
    return seen


def test_calibration_files_are_captured_by_default():
    assert {".xcal", ".trm"} <= set(DEFAULTS["capture"]["extensions"])


def test_new_watch_path_gets_its_own_baseline_instead_of_fake_creations(tmp_path, monkeypatch):
    monkeypatch.setattr(files_mod, "removable_drives", lambda: [])
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir(), new.mkdir()
    (old / "a.txt").write_text("a")
    (new / "motor.xcal").write_text("cal")
    (new / "trim.trm").write_text("trm")

    agent = make_agent(tmp_path / "home", [old])
    fs = FileSource(agent)
    fs.roots = [os.path.realpath(old)]
    fs._baseline()                                     # primera linea base: solo "old"

    fs.roots = sorted([os.path.realpath(old), os.path.realpath(new)])  # se agrega "new" a watch_paths
    seen = recorder(agent)
    fs._baseline()

    assert fs.pending == {}, "los archivos que ya existian en la carpeta nueva no son creaciones"
    done = [kw["data"] for t, kw in seen if t == "BASELINE_COMPLETED"][0]
    assert done["new_roots"] == [os.path.realpath(new)]
    assert agent.spool.index_get(os.path.join(os.path.realpath(new), "motor.xcal")) is not None


def test_changes_while_stopped_are_still_reported_for_known_roots(tmp_path, monkeypatch):
    monkeypatch.setattr(files_mod, "removable_drives", lambda: [])
    root = tmp_path / "docs"
    root.mkdir()
    (root / "a.txt").write_text("a")
    agent = make_agent(tmp_path / "home", [root])
    fs = FileSource(agent)
    fs.roots = [os.path.realpath(root)]
    fs._baseline()

    (root / "b.xcal").write_text("nuevo mientras estaba detenido")
    fs._baseline()
    assert os.path.join(os.path.realpath(root), "b.xcal") in fs.pending


def test_usb_drive_is_watched_while_connected(tmp_path, monkeypatch):
    docs, usb = tmp_path / "docs", tmp_path / "usb"
    docs.mkdir(), usb.mkdir()
    drives = []
    monkeypatch.setattr(files_mod, "removable_drives", lambda: list(drives))
    agent = make_agent(tmp_path / "home", [docs])
    fs = FileSource(agent)
    fs.cfg["baseline"] = False
    fs.start()
    try:
        seen = recorder(agent)
        drives.append(str(usb))                        # se conecta la memoria
        fs.rescan()
        assert str(usb) in fs.roots and fs.watched(os.path.join(str(usb), "x.xcal"))
        drives.clear()                                 # se retira
        fs.rescan()
        assert str(usb) not in fs.roots
        types = [t for t, _ in seen]
        assert types == ["REMOVABLE_MEDIA_CONNECTED", "REMOVABLE_MEDIA_REMOVED"]
    finally:
        fs.stop()
