# Operación de Watcher en Windows

Abra PowerShell **como administrador**. Estos comandos aplican a la instalación de Windows (ver [README](../README.md)),
que guarda sus datos en `C:\ProgramData` y el programa en `C:\Program Files\Watcher`.

## Consultar el estado

```powershell
$bin = "$env:ProgramFiles\Watcher\venv\Scripts"
& "$bin\watcher-agent.exe" --home "$env:ProgramData\Watcher" status
```

`connected True` indica que el agente llega al repositorio. `spool_depth` es el número de eventos aún pendientes
de enviar.

## Consultar la contraseña del dashboard

En la instalación de Windows, el ejecutable está dentro de `venv\Scripts`. Ejecute desde PowerShell
(como administrador si el directorio de datos no permite lectura):

```powershell
$bin = "$env:ProgramFiles\Watcher\venv\Scripts"
& "$bin\watcher-server.exe" --data "$env:ProgramData\WatcherServer" info
```

La salida incluye `admin password` (contraseña del dashboard) y `enroll token`. No comparta la salida completa.
Si el servidor usa otra carpeta de datos, reemplace `C:\ProgramData\WatcherServer` por la carpeta configurada.

## Pausar la auditoría

Esto mantiene instalado y ejecutándose el agente, pero deja de recoger eventos. La acción queda registrada:

```powershell
& "$bin\watcher-agent.exe" --home "$env:ProgramData\Watcher" disable
```

Para reanudarla:

```powershell
& "$bin\watcher-agent.exe" --home "$env:ProgramData\Watcher" enable
```

## Detener o iniciar Watcher

Para detener el agente y el repositorio local sin apagar Windows:

```powershell
& "$bin\watcher-agent.exe" --home "$env:ProgramData\Watcher" stop --wait 15
Stop-Service WatcherAudit -Force -ErrorAction SilentlyContinue
Stop-ScheduledTask -TaskName WatcherAuditAgent -ErrorAction SilentlyContinue
Stop-ScheduledTask -TaskName WatcherServer -ErrorAction SilentlyContinue
```

`Stop-ScheduledTask` puede dejar vivo el proceso hijo del servidor. Si el puerto 8443 sigue ocupado o se va a
borrar la base, cierre los procesos de Watcher también:

```powershell
$app = "$env:ProgramFiles\Watcher"
Get-CimInstance Win32_Process | Where-Object {
  ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($app, [StringComparison]::OrdinalIgnoreCase)) -or
  ($_.CommandLine -and $_.CommandLine -match 'watcher-(server|agent)|watcher\.agent|WatcherServer')
} | Where-Object { $_.ProcessId -ne $PID } | ForEach-Object {
  taskkill.exe /PID $_.ProcessId /T /F
}
```

Para iniciar de nuevo:

```powershell
Start-ScheduledTask -TaskName WatcherServer -ErrorAction SilentlyContinue
Start-Service WatcherAudit -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName WatcherAuditAgent -ErrorAction SilentlyContinue
```

La instalación puede usar el servicio o la tarea del agente; que uno de esos comandos indique que no existe es normal.

## Borrar los datos de la instalación local de demostración

Esto borra la cola local, la línea de tiempo central y las evidencias, pero conserva la instalación, configuración,
certificados y secretos. **No se puede deshacer.** Detenga todos los procesos de Watcher con los comandos anteriores
antes de borrar los archivos.

```powershell
$agentHome = "$env:ProgramData\Watcher"
$serverData = "$env:ProgramData\WatcherServer"
Remove-Item "$agentHome\data" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$serverData\audit.db*" -Force -ErrorAction SilentlyContinue
Remove-Item "$serverData\evidence" -Recurse -Force -ErrorAction SilentlyContinue
```

Al borrar `audit.db`, el servidor olvida la identidad del agente, aunque `credentials.json` se conserve. Inicie el
servidor y vuelva a enrolar el agente antes de iniciarlo:

```powershell
Start-ScheduledTask -TaskName WatcherServer
& "$bin\watcher-server.exe" --data "$serverData" info
```

Copie el valor de `enroll token` y úselo en el siguiente comando. No comparta ese token ni la salida de `info`:

```powershell
& "$bin\watcher-agent.exe" --home "$agentHome" enroll --token "PEGA_AQUI_EL_TOKEN" --force
Start-Service WatcherAudit -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName WatcherAuditAgent -ErrorAction SilentlyContinue
& "$bin\watcher-agent.exe" --home "$agentHome" status
```

Compruebe que el estado muestre `connected True`. El dashboard estará vacío salvo por los eventos nuevos.

> Si el repositorio está en otro equipo, borrar `C:\ProgramData\WatcherServer` en el equipo del agente no borra el
> historial central. El borrado central debe hacerse en el equipo que ejecuta el servidor; después hay que enrolar
> de nuevo cada agente.

### Limpiar también la contraseña y los secretos

El procedimiento anterior conserva `server_secrets.json`, por lo que conserva la contraseña del dashboard y el
token. Para reiniciarlos también, detenga Watcher como arriba y elimine ese archivo del servidor:

```powershell
Remove-Item "$serverData\server_secrets.json" -Force
```

Al iniciar el servidor se generarán una contraseña y un token nuevos. Consúltelos con el comando `info` anterior.
Después de borrar `audit.db`, vuelva a enrolar el agente usando el token nuevo antes de iniciarlo. Esto invalida las
credenciales anteriores; no borre `credentials.json` a menos que vaya a enrolar el agente de nuevo.

## Re-enrolar el agente y recuperar los eventos pendientes

Si `status` muestra `heartbeat rejected: HTTP 401 invalid agent credentials`, el servidor ya no conoce al agente
(se borró o recreó `audit.db`). Los eventos que el agente no alcanzó a enviar siguen en su cola local, pero llevan
el `endpoint_id` anterior y el servidor los rechaza. Este bloque re-enrola el agente y reencola esos eventos bajo la
identidad nueva:

```powershell
$bin = "$env:ProgramFiles\Watcher\venv\Scripts"; $h = "$env:ProgramData\Watcher"
$bk = "$h\backup-$(Get-Date -f yyyyMMdd-HHmmss)"
$tok = [regex]::Match((& "$bin\watcher-server.exe" --data "$env:ProgramData\WatcherServer" info) -join "`n", 'enroll token\s*:\s*(\S+)').Groups[1].Value
$url = (Get-Content "$h\credentials.json" -Raw | ConvertFrom-Json).server_url
Stop-ScheduledTask WatcherAuditAgent; Start-Sleep 5
New-Item -ItemType Directory $bk | Out-Null; Move-Item "$h\credentials.json", "$h\data" $bk
& "$bin\watcher-agent.exe" --home $h enroll --server $url --token $tok
& "$bin\watcher-agent.exe" --home $h recover $bk
Start-ScheduledTask WatcherAuditAgent
```

La copia anterior queda en `$bk` y no se modifica. Cada evento recuperado conserva su `event_id`, su fecha y su
contenido; se vuelve a sellar en la cadena nueva y lleva `recovered` con el `endpoint_id`, el `seq` y el hash
originales. Un evento `SPOOL_RECOVERED` registra cuántos eventos se importaron, de dónde y el SHA-256 de la cola
original. `recover` se niega si el agente está corriendo o si esa cola ya se importó. Si ya había hecho el respaldo
a mano, basta con `watcher-agent recover <carpeta del respaldo>` con el agente detenido.

Los eventos que el servidor había recibido antes de recrear `audit.db` no están en el agente: solo se recuperan
desde un respaldo de `C:\ProgramData\WatcherServer`.

## Desinstalar

```powershell
# Quita el programa y conserva datos y evidencias:
powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\Watcher\uninstall.ps1"
# Quita también datos, evidencias e identidad del equipo (pide escribir BORRAR):
powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\Watcher\uninstall.ps1" -BorrarDatos
```
