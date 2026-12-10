
---

## Instalar o actualizar

Correr el mismo comando otra vez **actualiza** a esta versión y conserva la configuración, la
identidad del equipo y las evidencias.

| | Comando (PowerShell como Administrador) |
|---|---|
| Probar todo en un equipo | `irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1 \| iex` |
| Repositorio central | `& ([scriptblock]::Create((irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1))) -Modo repositorio` |
| Agente (Windows) | `& ([scriptblock]::Create((irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1))) -Modo agente -Server https://REPO:8443 -Token TOKEN -CaFile ca.pem` |
| Agente (macOS) | `curl -fsSL https://github.com/raalzate/watcher-audit/releases/latest/download/install-macos.sh \| sudo bash -s -- https://REPO:8443 TOKEN ca.pem` |

Para fijar esta versión exacta, agregue `-Version X.Y.Z` (Windows) o `WATCHER_VERSION=X.Y.Z` (macOS).
Los instaladores verifican el SHA-256 de lo que descargan contra `SHA256SUMS`.

Guía completa: [README](https://github.com/raalzate/watcher-audit#readme) ·
Operación en Windows: [docs/OPERACION_WINDOWS.md](https://github.com/raalzate/watcher-audit/blob/main/docs/OPERACION_WINDOWS.md)
