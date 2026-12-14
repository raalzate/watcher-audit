# Watcher

Registra lo que pasa con los archivos de un equipo (quién, cuándo, con qué programa, si había una sesión
remota abierta) y guarda copias como evidencia en un repositorio central con dashboard.

Solo observa: no bloquea, no modifica ni borra nada, y no captura teclas, pantalla ni contraseñas.
Lo que no ve: [docs/LIMITACIONES.md](docs/LIMITACIONES.md).

## Instalar

PowerShell **como Administrador**. No hace falta Python ni clonar nada.

**Probar en un solo equipo** (repositorio + agente en el mismo PC):

```powershell
irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1 | iex
```

Al terminar abre el dashboard. Contraseña inicial: `1234568`.

**Producción** (el repositorio va en un equipo distinto de los auditados):

```powershell
# 1. En el equipo del repositorio. Imprime el token, dónde quedó ca.pem y el comando del paso 2.
& ([scriptblock]::Create((irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1))) -Modo repositorio

# 2. En cada equipo auditado, en la carpeta donde copió ca.pem:
& ([scriptblock]::Create((irm https://github.com/raalzate/watcher-audit/releases/latest/download/install.ps1))) -Modo agente -Server https://REPO:8443 -Token TOKEN -CaFile ca.pem
```

macOS (agente, necesita Python 3.11+):

```bash
curl -fsSL https://github.com/raalzate/watcher-audit/releases/latest/download/install-macos.sh | sudo bash -s -- https://REPO:8443 TOKEN ca.pem
```

- **Actualizar**: repetir el mismo comando. Se conservan configuración, identidad y evidencias.
- **Desinstalar** (Windows): `powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\Watcher\uninstall.ps1"`
  (agregue `-BorrarDatos` para borrar también las evidencias).
- **Cambiar la contraseña** del dashboard:
  `& "$env:ProgramFiles\Watcher\venv\Scripts\watcher-server.exe" --data "$env:ProgramData\WatcherServer" set-password`

Más comandos (pausar, estado, reenrolar, recuperar eventos): [docs/OPERACION_WINDOWS.md](docs/OPERACION_WINDOWS.md).

## Usar el dashboard

- **Buscar archivo**: escriba nombre, extensión o parte de la ruta y vea todo lo que le pasó, con la copia
  guardada. Descargue un informe ZIP (para leer) o CSV (para Excel).
- **Endpoints y agentes**: encienda o apague la vigilancia y elija qué carpetas, tipos de archivo y
  actividad registra cada equipo. Se aplica en unos 15 s, sin reiniciar, y queda registrado quién lo hizo.
- **Sesiones remotas**: todo lo que ocurrió mientras había un TeamViewer, AnyDesk o escritorio remoto abierto.
- **Integridad**: comprueba que ningún registro ni evidencia fue alterado.
- **Retirar** un equipo (en Endpoints y agentes): su agente se desinstala solo; el historial queda.
- **Mantenimiento**: apagar o encender la vigilancia en todos los equipos, o **empezar de cero**
  (vacía el repositorio archivando o borrando lo anterior, sin reinstalar).

## Publicar una versión

1. Subir `version` en `pyproject.toml`.
2. Agregar `## X.Y.Z — AAAA-MM-DD` con los cambios en [CHANGELOG.md](CHANGELOG.md).
3. `git tag vX.Y.Z && git push origin vX.Y.Z`

GitHub Actions corre las pruebas y publica la release que usan los comandos de instalación.

## Desarrollo

```bash
uv run --extra server --extra dev pytest -q
uv run --extra server watcher-server --data ./server-data run --port 8443    # http://127.0.0.1:8443
```

Requisitos del producto: [docs/PRD.md](docs/PRD.md).
