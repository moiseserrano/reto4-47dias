<#
.SYNOPSIS
  Hunt-IOC.ps1 - Caza basica de IOC en DC01 (Reto 4, Grupo Silver Suns)
.DESCRIPTION
  Solo lectura: consulta los registros de Windows y no modifica el sistema.
  Detecta:
    T1136     Crear cuenta          -> Security 4720
    T1053     Tarea programada      -> Security 4698
    T1110     Fuerza bruta          -> Security 4625 / 4776 (umbral) y 4740
    T1070.001 Borrado de log        -> Security 1102
    T1059.001 PowerShell ofuscado   -> PowerShell/Operational 4104
    Correlacion con Sysmon 1 (linea de comandos de procesos)
  Exporta los hallazgos a CSV.
.EXAMPLE
  .\Hunt-IOC.ps1 -Horas 1 -Umbral 5
#>
[CmdletBinding()]
param(
    [int]$Horas = 1,                      # ventana de busqueda hacia atras
    [int]$Umbral = 5,                     # fallos minimos para alertar fuerza bruta
    [string]$Salida = "C:\evidencias"     # carpeta del reporte CSV
)

$desde = (Get-Date).AddHours(-$Horas)
$hallazgos = New-Object System.Collections.Generic.List[object]

function Get-Eventos($log, $ids) {
    Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $desde } -ErrorAction SilentlyContinue
}
function Get-Campo($evento, $nombre) {
    $xml = [xml]$evento.ToXml()
    ($xml.Event.EventData.Data | Where-Object { $_.Name -eq $nombre }).'#text'
}
function Add-Hallazgo($hora, $tecnica, $id, $severidad, $detalle) {
    $hallazgos.Add([pscustomobject]@{
        Hora = $hora; Tecnica = $tecnica; EventoId = $id; Severidad = $severidad; Detalle = $detalle
    })
}

# --- T1136: creacion de cuentas ---
foreach ($e in (Get-Eventos 'Security' 4720)) {
    Add-Hallazgo $e.TimeCreated 'T1136 Crear cuenta' 4720 'Alta' `
        ("Cuenta '{0}' creada por '{1}'" -f (Get-Campo $e 'TargetUserName'), (Get-Campo $e 'SubjectUserName'))
}

# --- T1053: tareas programadas nuevas ---
foreach ($e in (Get-Eventos 'Security' 4698)) {
    Add-Hallazgo $e.TimeCreated 'T1053 Tarea programada' 4698 'Alta' `
        ("Tarea '{0}' creada por '{1}'" -f (Get-Campo $e 'TaskName'), (Get-Campo $e 'SubjectUserName'))
}

# --- T1110: fuerza bruta (agrupa fallos por evento, cuenta y origen) ---
$fallos = @()
foreach ($e in (Get-Eventos 'Security' 4625)) {
    $fallos += [pscustomobject]@{ Id = 4625; Cuenta = Get-Campo $e 'TargetUserName'; Origen = Get-Campo $e 'IpAddress'; Hora = $e.TimeCreated }
}
foreach ($e in (Get-Eventos 'Security' 4776)) {
    if ((Get-Campo $e 'Status') -ne '0x0') {
        $fallos += [pscustomobject]@{ Id = 4776; Cuenta = Get-Campo $e 'TargetUserName'; Origen = Get-Campo $e 'Workstation'; Hora = $e.TimeCreated }
    }
}
$fallos | Group-Object Id, Cuenta, Origen | Where-Object { $_.Count -ge $Umbral } | ForEach-Object {
    $p = @($_.Group | Sort-Object Hora)
    Add-Hallazgo $p[-1].Hora 'T1110 Fuerza bruta' $p[0].Id 'Alta' `
        ("{0} fallos para '{1}' desde '{2}' ({3:HH:mm:ss} a {4:HH:mm:ss})" -f $_.Count, $p[0].Cuenta, $p[0].Origen, $p[0].Hora, $p[-1].Hora)
}
foreach ($e in (Get-Eventos 'Security' 4740)) {
    Add-Hallazgo $e.TimeCreated 'T1110 Cuenta bloqueada' 4740 'Media' `
        ("Cuenta '{0}' bloqueada (origen: {1})" -f (Get-Campo $e 'TargetUserName'), (Get-Campo $e 'TargetDomainName'))
}

# --- T1070.001: borrado del registro de seguridad ---
foreach ($e in (Get-Eventos 'Security' 1102)) {
    $quien = ([xml]$e.ToXml()).Event.UserData.LogFileCleared.SubjectUserName
    Add-Hallazgo $e.TimeCreated 'T1070.001 Borrado de log' 1102 'Critica' "Registro de seguridad borrado por '$quien'"
}

# --- T1059.001: PowerShell sospechoso (excluye este mismo script) ---
$patronPS = 'EncodedCommand|FromBase64String|DownloadString|Invoke-Expression|IEX\s*\('
foreach ($e in (Get-Eventos 'Microsoft-Windows-PowerShell/Operational' 4104)) {
    $texto = Get-Campo $e 'ScriptBlockText'
    if ($texto -match $patronPS -and $texto -notmatch 'Hunt-IOC') {
        $corto = ($texto -replace '\s+', ' ')
        if ($corto.Length -gt 120) { $corto = $corto.Substring(0, 120) + '...' }
        Add-Hallazgo $e.TimeCreated 'T1059.001 PowerShell' 4104 'Media' $corto
    }
}

# --- Correlacion Sysmon 1: lineas de comando de las tecnicas ---
$patronProc = 'schtasks(\.exe)?\s.*/create|net1?(\.exe)?\s.*user\s.*/add|\s-e(nc|ncodedcommand)?\s'
foreach ($e in (Get-Eventos 'Microsoft-Windows-Sysmon/Operational' 1)) {
    $cmd = Get-Campo $e 'CommandLine'
    if ($cmd -match $patronProc) {
        Add-Hallazgo $e.TimeCreated 'Sysmon proceso' 1 'Info' ("{0} | usuario: {1}" -f $cmd, (Get-Campo $e 'User'))
    }
}

# --- Reporte ---
Write-Host "=== Hunt-IOC | $env:COMPUTERNAME | desde $desde | umbral $Umbral ===" -ForegroundColor Cyan
if ($hallazgos.Count -eq 0) {
    Write-Host "Sin hallazgos en la ventana revisada." -ForegroundColor Green
    exit 0
}
if (-not (Test-Path $Salida)) { New-Item -ItemType Directory -Path $Salida | Out-Null }
$archivo = Join-Path $Salida ("hunt-ioc-{0:yyyyMMdd-HHmmss}.csv" -f (Get-Date))
$ordenados = $hallazgos | Sort-Object Hora
$ordenados | Export-Csv $archivo -NoTypeInformation -Encoding UTF8
$ordenados | Format-Table Hora, Tecnica, EventoId, Severidad, Detalle -AutoSize -Wrap
Write-Host ("{0} hallazgos. Reporte: {1}" -f $hallazgos.Count, $archivo) -ForegroundColor Yellow
exit 1
