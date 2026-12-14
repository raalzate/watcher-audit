# Cambios

Cada versión publicada tiene aquí su sección `## X.Y.Z — AAAA-MM-DD`: la release de GitHub toma sus
notas de esta sección y falla si no existe. Escriba lo que cambia **para quien instala y opera**, no
los commits.

## 0.2.0 — 2026-12-14

Todo se puede hacer desde el dashboard, sin comandos.

- **Retirar equipo** (Endpoints y agentes): el agente deja constancia, envía lo pendiente y se desinstala
  solo en su próximo latido. Opcional: borrar también sus datos locales. Si el equipo ya no responde,
  «Quitar de la lista». El historial del equipo se conserva. Si el repositorio está en ese mismo
  equipo, sigue funcionando. **Solo funciona con agentes 0.2.0 o posteriores**: actualice primero
  los agentes.
- Nueva sección **Mantenimiento**:
  - **Apagar o encender la vigilancia en todos los equipos** a la vez.
  - **Empezar de cero**: deja el repositorio vacío sin reinstalar nada. Archiva lo anterior (o lo borra),
    conserva contraseña, token y equipos, y pide la contraseña y escribir BORRAR. Opcional: retirar
    también todos los equipos.
  - **Copias archivadas**: verlas y borrarlas.
- **Inicio de sesión**: dice cuántos intentos quedan y, si se bloquea, cuánto falta para volver a
  intentar (cuenta regresiva).
- `uninstall.ps1 -SoloAgente` quita solo el agente y deja el repositorio del mismo equipo.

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
