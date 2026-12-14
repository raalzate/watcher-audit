<#
Retira Watcher de este equipo.

  Desinstalar, conservando datos y evidencias en C:\ProgramData:
      powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\Watcher\uninstall.ps1"        (lo deja ahi el instalador)

  Quitar TODO (tambien evidencias, linea de tiempo e identidad del equipo; no se puede deshacer):
      powershell -ExecutionPolicy Bypass -File "$env:ProgramFiles\Watcher\uninstall.ps1" -BorrarDatos

  -Si salta la confirmacion de -BorrarDatos (para scripts).

  -SoloAgente quita solo el agente: si el repositorio esta en este mismo equipo, sigue funcionando.
  Es lo que usa "Retirar equipo" del dashboard: el agente se copia este script a C:\Windows\Temp y lo
  lanza con -Si -SoloAgente -EsperarPid <su PID> (y -BorrarDatos si se pidio). Deja su registro en
  C:\Windows\Temp\watcher-retiro.log.
#>
param(
  [switch]$BorrarDatos,
  [switch]$Si,
  [switch]$SoloAgente,
  [int]$EsperarPid = 0
)
$ErrorActionPreference = 'Stop'
if ($SoloAgente) {
  try { Start-Transcript -Path (Join-Path $env:SystemRoot 'Temp\watcher-retiro.log') -Append | Out-Null } catch { }
}
if ($EsperarPid) {
  # El agente que pidio el retiro termina de entregar sus ultimos eventos antes de que se lo quite.
  Wait-Process -Id $EsperarPid -Timeout 60 -ErrorAction SilentlyContinue
}
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $esAdmin) {
  if (-not $PSCommandPath) { throw 'Abra PowerShell como Administrador y repita el comando.' }
  $argv = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"")
  if ($BorrarDatos) { $argv += '-BorrarDatos' }
  if ($Si) { $argv += '-Si' }
  Start-Process powershell.exe -Verb RunAs -ArgumentList $argv
  Write-Host 'La desinstalacion sigue en la ventana de Administrador que se acaba de abrir.'
  exit 0
}

$AppDir     = Join-Path $env:ProgramFiles 'Watcher'
$Bin        = Join-Path $AppDir 'venv\Scripts'
$AgentHome  = Join-Path $env:ProgramData 'Watcher'
$ServerData = Join-Path $env:ProgramData 'WatcherServer'

if ($BorrarDatos -and -not $Si) {
  Write-Host ''
  Write-Host 'ATENCION: se borraran para siempre las evidencias, la linea de tiempo y la identidad del equipo:' -ForegroundColor Red
  Write-Host "  $AgentHome"
  if (-not $SoloAgente) { Write-Host "  $ServerData" }
  $r = Read-Host 'Escriba BORRAR para confirmar (cualquier otra cosa conserva los datos)'
  if ($r -ne 'BORRAR') { $BorrarDatos = $false; Write-Host 'Se conservan los datos.' }
}

function Paso([string]$Texto) { Write-Host "==> $Texto" -ForegroundColor Cyan }

# Procesos de Watcher. Por CIM y no por Get-Process: Get-Process no siempre ve la ruta de procesos
# SYSTEM, y Stop-ScheduledTask cierra el lanzador de uv pero no el python.exe hijo que sigue
# escuchando en el puerto. Se busca por ruta y por linea de comandos, y se mata el arbol.
function Procesos-Watcher {
  Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($AppDir, [StringComparison]::OrdinalIgnoreCase)) -or
    ($_.CommandLine -and $_.CommandLine -match 'watcher-(server|agent)|watcher\.agent|WatcherServer')
  } | Where-Object { $_.ProcessId -ne $PID } | Where-Object {
    # con -SoloAgente el repositorio de este equipo no se toca
    -not ($SoloAgente -and $_.CommandLine -and $_.CommandLine -match 'watcher-server|WatcherServer')
  }
}
$hayServidor = [bool](Get-ScheduledTask -TaskName 'WatcherServer' -ErrorAction SilentlyContinue)

# 1. Parada limpia del agente: el repositorio registra AGENT_STOPPED en vez de una alerta.
$wa = Join-Path $Bin 'watcher-agent.exe'
if (-not $EsperarPid -and (Test-Path $wa) -and (Test-Path (Join-Path $AgentHome 'data\spool.db'))) {
  Paso 'Deteniendo el agente (parada limpia)'
  & $wa --home $AgentHome stop --wait 15 | Out-Host
}

# 2. Servicio y tareas programadas (primero se desregistran, para que nada los vuelva a lanzar).
Paso 'Quitando servicio y tareas programadas'
if (Get-Service WatcherAudit -ErrorAction SilentlyContinue) {
  Stop-Service WatcherAudit -Force -ErrorAction SilentlyContinue
  sc.exe delete WatcherAudit | Out-Null
}
$tareas = if ($SoloAgente) { @('WatcherAuditAgent') } else { @('WatcherAuditAgent', 'WatcherServer') }
foreach ($t in $tareas) {
  if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $t -Confirm:$false
  }
}

# 3. Lo que siga vivo (el repositorio en localhost, sobre todo) se mata con su arbol.
Paso 'Cerrando procesos de Watcher'
# Continue en este tramo: en PS 5.1, "2>$null" con Stop convierte el stderr de taskkill en excepcion
# (y taskkill escribe en stderr cuando el hijo ya murio junto con el padre).
$ErrorActionPreference = 'Continue'
for ($i = 0; $i -lt 3; $i++) {
  $vivos = @(Procesos-Watcher)
  if (-not $vivos) { break }
  foreach ($p in $vivos) {
    Write-Host "  cerrando PID $($p.ProcessId) $($p.Name)"
    taskkill.exe /PID $p.ProcessId /T /F 2>$null | Out-Null
  }
  Start-Sleep -Seconds 1
}
$ErrorActionPreference = 'Stop'

if (-not $SoloAgente) {
  Get-NetFirewallRule -DisplayName 'Watcher repositorio' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

# 4. Archivos. El programa es el mismo para agente y repositorio: con -SoloAgente se queda si el repositorio sigue.
$quitarPrograma = -not ($SoloAgente -and $hayServidor)
if ($quitarPrograma) {
  Paso "Borrando $AppDir"
  if (Test-Path $AppDir) { Remove-Item -Recurse -Force $AppDir }
}

$carpetasDatos = if ($SoloAgente) { @($AgentHome) } else { @($AgentHome, $ServerData) }
if ($BorrarDatos) {
  Paso 'Borrando datos y evidencias'
  foreach ($d in $carpetasDatos) {
    if (Test-Path $d) {
      # las evidencias quedan de solo lectura a proposito; se quita el atributo para poder borrarlas
      Get-ChildItem $d -Recurse -Force -File -ErrorAction SilentlyContinue |
        ForEach-Object { $_.IsReadOnly = $false }
      Remove-Item -Recurse -Force $d
    }
  }
  # DLL que pywin32_postinstall copio a System32 (solo las de este Python 3.12)
  foreach ($dll in $(if ($quitarPrograma) { @('pywintypes312.dll', 'pythoncom312.dll') } else { @() })) {
    $ruta = Join-Path $env:SystemRoot "System32\$dll"
    if (Test-Path $ruta) { Remove-Item -Force $ruta -ErrorAction SilentlyContinue }
  }
}

# 5. Verificacion: que no quede nada escuchando ni registrado.
Write-Host ''
$restos = @()
if (Get-Service WatcherAudit -ErrorAction SilentlyContinue) { $restos += 'servicio WatcherAudit' }
foreach ($t in $tareas) { if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) { $restos += "tarea programada $t" } }
if (@(Procesos-Watcher)) { $restos += 'procesos de Watcher' }
if ($quitarPrograma -and (Test-Path $AppDir)) { $restos += $AppDir }
if ($BorrarDatos) { foreach ($d in $carpetasDatos) { if (Test-Path $d) { $restos += $d } } }

if ($restos) {
  Write-Host "Quedaron restos: $($restos -join ', '). Reinicie el equipo y vuelva a correr este script." -ForegroundColor Yellow
  exit 1
}
if ($SoloAgente) {
  Write-Host 'Agente retirado: sin servicio, sin tarea, sin procesos.' -ForegroundColor Green
  if (-not $quitarPrograma) { Write-Host 'El repositorio de este equipo sigue funcionando.' }
  if ($BorrarDatos) { Write-Host "Datos del agente borrados ($AgentHome)." }
  else { Write-Host "Datos del agente conservados en $AgentHome." }
  if ($PSCommandPath -and $PSCommandPath.StartsWith((Join-Path $env:SystemRoot 'Temp'), [StringComparison]::OrdinalIgnoreCase)) {
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
  }
  try { Stop-Transcript | Out-Null } catch { }
  exit 0
}
Write-Host 'Watcher retirado: sin servicio, sin tareas, sin procesos.' -ForegroundColor Green
if ($BorrarDatos) {
  Write-Host 'Datos y evidencias borrados.'
} else {
  Write-Host "Datos conservados en $AgentHome y $ServerData (borrarlos: -BorrarDatos)."
}
Write-Host 'Puede borrar tambien la carpeta donde descomprimio el repo.'
