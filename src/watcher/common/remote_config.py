"""Configuración que el dashboard puede cambiar en un agente, con su validación.

Solo se puede tocar lo que amplía o reduce QUÉ se observa. Quedan fuera a propósito la dirección del
repositorio y los certificados (desviarían los eventos a otro servidor) y la lista de archivos sensibles que
nunca se copian (claves, .env, credenciales): esa protección no se puede apagar a distancia.
"""
from __future__ import annotations

import copy
import re

MAX_EVIDENCE_MB = 100      # el repositorio rechaza evidencias más grandes
MAX_ITEMS = 50

# sección -> clave -> tipo
SCHEMA: dict[str, dict[str, str]] = {
    "files": {"watch_paths": "paths", "removable_drives": "bool", "exclude_extra": "patterns"},
    "capture": {"enabled": "bool", "extensions": "extensions", "max_mb": "mb", "baseline_capture": "bool"},
    "processes": {"enabled": "bool"},
    "sessions": {"enabled": "bool"},
    "windows_eventlog": {"network_events": "bool"},
}

LABELS = {
    "files.watch_paths": "Carpetas vigiladas", "files.removable_drives": "Memorias USB",
    "files.exclude_extra": "Carpetas o archivos a ignorar", "capture.enabled": "Guardar copias",
    "capture.extensions": "Tipos de archivo a copiar", "capture.max_mb": "Tamaño máximo de cada copia",
    "capture.baseline_capture": "Copiar también lo que ya existía", "processes.enabled": "Programas abiertos",
    "sessions.enabled": "Sesiones remotas", "windows_eventlog.network_events": "Conexiones de red",
}

_EXT = re.compile(r"^\.[A-Za-z0-9_\-]{1,15}$")
_ABS = re.compile(r"^([A-Za-z]:[\\/]|/|\\\\)")


def _str_list(value, what: str, errors: list[str]) -> list[str]:
    if isinstance(value, str):
        value = value.replace(",", "\n").splitlines()
    if not isinstance(value, list):
        errors.append(f"{what}: debe ser una lista.")
        return []
    items = [str(v).strip() for v in value if str(v).strip()]
    if len(items) > MAX_ITEMS:
        errors.append(f"{what}: como máximo {MAX_ITEMS} elementos.")
    return list(dict.fromkeys(items))[:MAX_ITEMS]


def validate(settings) -> tuple[dict, list[str]]:
    """Devuelve (configuración limpia, errores en español). Una configuración vacía es válida: significa
    «usar la configuración local del equipo»."""
    errors: list[str] = []
    clean: dict = {}
    if settings in (None, {}):
        return {}, []
    if not isinstance(settings, dict):
        return {}, ["La configuración debe ser un objeto."]
    for section, values in settings.items():
        if section not in SCHEMA:
            errors.append(f"«{section}» no se puede configurar desde el dashboard.")
            continue
        if not isinstance(values, dict):
            errors.append(f"«{section}» debe ser un objeto.")
            continue
        for key, value in values.items():
            kind = SCHEMA[section].get(key)
            what = LABELS.get(f"{section}.{key}", f"{section}.{key}")
            if kind is None:
                errors.append(f"«{section}.{key}» no se puede configurar desde el dashboard.")
                continue
            if kind == "bool":
                if not isinstance(value, bool):
                    errors.append(f"{what}: debe ser sí o no.")
                    continue
            elif kind == "mb":
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not 1 <= value <= MAX_EVIDENCE_MB:
                    errors.append(f"{what}: escriba un número de 1 a {MAX_EVIDENCE_MB} (MB).")
                    continue
                value = int(value)
            elif kind == "paths":
                value = _str_list(value, what, errors)
                bad = [p for p in value if not _ABS.match(p) or len(p) > 260]
                if bad:
                    errors.append(f"{what}: use rutas completas, por ejemplo C:\\Intelect o C:\\Users\\*\\Desktop."
                                  f" Revise: {', '.join(bad[:3])}")
                    continue
                if not value:
                    errors.append(f"{what}: indique al menos una carpeta.")
                    continue
                value = [p.replace("\\", "/") for p in value]
            elif kind == "patterns":
                value = _str_list(value, what, errors)
                if any(len(p) > 260 for p in value):
                    errors.append(f"{what}: hay un patrón demasiado largo.")
                    continue
                value = [p.replace("\\", "/") for p in value]
            elif kind == "extensions":
                value = [e if e.startswith(".") else "." + e for e in _str_list(value, what, errors)]
                value = [e.lower() for e in value]
                bad = [e for e in value if not _EXT.match(e)]
                if bad:
                    errors.append(f"{what}: escriba extensiones como .pdf o xcal. Revise: {', '.join(bad[:3])}")
                    continue
            clean.setdefault(section, {})[key] = value
    return clean, errors


def apply(cfg: dict, settings: dict) -> dict:
    """La configuración del agente con lo del dashboard encima. No modifica `cfg`."""
    out = copy.deepcopy(cfg)
    for section, values in (settings or {}).items():
        for key, value in values.items():
            if section == "capture" and key == "max_mb":
                out["capture"]["max_bytes"] = value * 1024 * 1024
            elif section == "files" and key == "exclude_extra":
                out["files"]["exclude"] = list(out["files"]["exclude"]) + [p for p in value
                                                                           if p not in out["files"]["exclude"]]
            else:
                out[section][key] = value
    return out


def effective(cfg: dict) -> dict:
    """Lo que el agente usa realmente, en el mismo formato que `validate` (para mostrarlo en el dashboard)."""
    return {
        "files": {"watch_paths": list(cfg["files"]["watch_paths"]),
                  "removable_drives": bool(cfg["files"].get("removable_drives", False)), "exclude_extra": []},
        "capture": {"enabled": bool(cfg["capture"]["enabled"]), "extensions": list(cfg["capture"]["extensions"]),
                    "max_mb": max(1, round(cfg["capture"]["max_bytes"] / 1024 / 1024)),
                    "baseline_capture": bool(cfg["capture"]["baseline_capture"])},
        "processes": {"enabled": bool(cfg["processes"]["enabled"])},
        "sessions": {"enabled": bool(cfg["sessions"]["enabled"])},
        "windows_eventlog": {"network_events": bool(cfg["windows_eventlog"].get("network_events", False))},
    }


def diff(before: dict, after: dict) -> list[str]:
    """Frases cortas con lo que cambió, para el evento CONFIG_CHANGED."""
    out = []
    for section, keys in SCHEMA.items():
        for key in keys:
            a = before.get(section, {}).get(key)
            b = after.get(section, {}).get(key)
            if a != b:
                out.append(f"{LABELS[f'{section}.{key}']}: {a} → {b}")
    return out
