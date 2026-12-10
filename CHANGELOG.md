# Cambios

Cada versión publicada tiene aquí su sección `## X.Y.Z — AAAA-MM-DD`: la release de GitHub toma sus
notas de esta sección y falla si no existe. Escriba lo que cambia **para quien instala y opera**, no
los commits.

## 0.1.0 — 2026-12-10

Primera versión publicada.

- **Instalación de una línea** en Windows (`irm …/install.ps1 | iex`) y macOS (`curl … | sudo bash`):
  baja la release, verifica su SHA-256 y no hace falta clonar el repositorio ni instalar Python.
- El desinstalador queda en `C:\Program Files\Watcher\uninstall.ps1`.
- `watcher-agent recover` recupera eventos no enviados de un spool anterior (tras reenrolar).
- **Dashboard**: horas en la zona del navegador (UTC exacto al pasar el mouse), selectores de fecha,
  tipos de evento en español, último latido relativo («hace 12 s»), resumen, equipos y alertas que
  se actualizan solos, tarjetas del resumen que llevan a su sección, filas usables con teclado.
- Encender, apagar y configurar la vigilancia de cada equipo desde el dashboard.
- Búsqueda de archivos e informes legibles (ZIP con copias, CSV para Excel).
- Vigilancia de carpetas de calibración y memorias USB.
- Vista de logs por grupos y streams.
