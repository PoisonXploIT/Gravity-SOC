# Instala, usa, actualiza y quita Gravity en un Windows de verdad.
# SOLO en una maquina desechable, como administrador: borra lo que haya de Gravity.
# Uso: pwsh instalador-windows.ps1 CARPETA_CON_LOS_PROGRAMAS
param([Parameter(Mandatory)][string]$Carpeta)
if ($env:GRAVITY_MAQUINA_DESECHABLE -ne '1') { Write-Host 'Hace falta GRAVITY_MAQUINA_DESECHABLE=1'; exit 2 }
Remove-Item Env:GRAVITY_MAQUINA_DESECHABLE
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location $Carpeta
$S = "$env:ProgramFiles\Gravity SOC\gravity-server.exe"; $D = "$env:ProgramData\Gravity SOC"; $U = 'https://127.0.0.1:8443/api/v1'
$Desinstalar = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; $script:mal = 0; $script:salida = ''
function Va($que, $ok) { if ($ok) { Write-Host "OK    $que" } else { $script:mal++; Write-Host "FALLO $que"; $script:salida -split "`n" | ForEach-Object { Write-Host "      $_" } } }
function Corre($exe) { $script:salida = (& $exe @args 2>&1 | Out-String); $LASTEXITCODE }
function Pide($ruta, $cuerpo, $cabeceras) {
  $p = @{ Uri = "$U/$ruta"; SkipCertificateCheck = $true; SkipHttpErrorCheck = $true; Headers = $cabeceras }
  if ($cuerpo) { $p.Method = 'Post'; $p.Body = $cuerpo; $p.ContentType = 'application/json' }
  try { (Invoke-WebRequest @p).StatusCode } catch { $script:salida = "$_"; 0 }
}
function Estado($n) { $x = Get-Service $n -ErrorAction SilentlyContinue; if ($x) { "$($x.Status)" } else { 'no esta' } }
function Limpio { -not (Test-Path $D) -and -not (Test-Path (Split-Path $S)) -and -not (Get-Service Gravity* -ErrorAction SilentlyContinue) -and -not (Test-Path "$Desinstalar\Gravity*") -and -not (Get-NetFirewallRule -DisplayName 'Gravity SOC*' -ErrorAction SilentlyContinue) -and -not ((net localgroup 'Event Log Readers') -match 'Gravity') }
if (-not (Limpio)) { Write-Host 'Aqui ya hay algo de Gravity'; exit 2 }

Write-Host '== Lo que no debe instalarse'
Va 'un modo mal escrito' ((Corre .\gravity-server.exe instalar --si --modo enpresa) -eq 1)
$o = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 8443); $o.Start()
Va 'un puerto ocupado' ((Corre .\gravity-server.exe instalar --si) -eq 1); $o.Stop()
New-Item -ItemType Directory $D | Out-Null; 'suyo' > "$D\cosa.txt"; icacls $D /setowner '*S-1-5-32-545' | Out-Null
Va 'si otra persona ha creado antes la carpeta de datos' ((Corre .\gravity-server.exe instalar --si) -eq 1 -and $script:salida -match 'administrador' -and (Test-Path "$D\cosa.txt"))
Remove-Item $D -Recurse -Force
Va 'el agente, sin Sysmon' (('' | & .\gravity-agent.exe instalar --si 2>&1 | Out-String) -match 'Sysmon' -and $LASTEXITCODE -eq 1)
Va 'no queda nada de los intentos' (Limpio)

Write-Host '== Servidor para la red'
Va 'se instala' ((Corre .\gravity-server.exe instalar --si --red --usuario ana --sin-agente) -eq 0)
$clave = if ($script:salida -match '(?m)^  Contrase\S+a\s+(\S+)') { $Matches[1] }
$x = Get-CimInstance Win32_Service -Filter "Name='GravityServidor'"
Va "corre con su cuenta ($($x.StartName))" ($x.StartName -eq 'NT SERVICE\GravityServidor' -and $x.State -eq 'Running')
Va 'arrancara al encender' ($x.StartMode -eq 'Auto')
$quienes = (Get-Acl "$D\servidor").Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
Va "la carpeta de datos es privada ($($quienes -join ', '))" (@($quienes).Count -eq 3 -and (Get-Acl "$D\servidor").AreAccessRulesProtected -and -not ($quienes -match 'Users|Everyone|Authenticated'))
Va 'y la configuracion' (-not ((Get-Acl "$D\servidor.env").Access.IdentityReference.Value -match 'Users|Everyone|Authenticated'))
$r = Get-NetFirewallRule -DisplayName 'Gravity SOC Servidor' -ErrorAction SilentlyContinue
Va "abre el puerto solo en redes privadas ($($r.Profile))" ($r -and "$($r.Profile)" -notmatch 'Public|Any')
Va 'sale en Aplicaciones instaladas' (Test-Path "$Desinstalar\GravityServidor")
$entrar = @{ usuario = 'ana'; contrasena = $clave } | ConvertTo-Json
Va 'se entra con el usuario creado' ((Pide 'ui/entrar' $entrar @{ 'X-Gravity' = '1' }) -eq 200)
$k = (& $S clave crear agente pc-prueba 2>$null)
$ev = @{ event_type = 'file_creation'; os = 'windows'; severity = 'info' } | ConvertTo-Json
Va 'tras usar las ordenes de administrador, el servicio sigue pudiendo escribir' ((Pide 'events' $ev @{ 'X-API-Key' = $k }) -eq 202)
Va 'escribe su registro en un fichero' ((Get-Content "$D\servidor\registro.log" -Raw) -match 'GRAVITY SOC SERVER')

Write-Host '== Se recupera solo'
Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='GravityServidor'").ProcessId -Force; Start-Sleep 12
Va 'vuelve tras caerse' ((Estado GravityServidor) -eq 'Running' -and (Pide 'health') -eq 200)

Write-Host '== Actualizar'
$antes = (Get-FileHash "$D\servidor.env").Hash
Va 'el servidor' ((Corre .\gravity-server.exe instalar --si) -eq 0)
Va 'conserva la configuracion y los usuarios' ((Get-FileHash "$D\servidor.env").Hash -eq $antes -and (Pide 'ui/entrar' $entrar @{ 'X-Gravity' = '1' }) -eq 200)

Write-Host '== Leer eventos protegidos sin ser administrador'
Va 'se instala la prueba' ((Corre .\gravity-lector.exe instalar) -eq 0); Start-Sleep 4
$script:salida = Get-Content "$D\lector\resultado.txt" -Raw -ErrorAction SilentlyContinue
Va "lee con su cuenta ($(($script:salida -replace '\s+', ' ').Trim()))" ($script:salida -match '^LEE' -and $script:salida -match 'nt service\\gravitylector')
Va 'y se quita' ((Corre .\gravity-lector.exe desinstalar --si --borrar-datos) -eq 0)

Write-Host '== Quitar'
Va 'el servidor, sin borrar datos' ((Corre .\gravity-server.exe desinstalar --si) -eq 0)
Va 'quedan los datos y nada mas' ((Test-Path "$D\servidor\gravity-soc.db") -and -not (Test-Path $S) -and (Estado GravityServidor) -eq 'no esta')
Va 'al volver a instalar los usa' ((Corre .\gravity-server.exe instalar --si) -eq 0 -and (Pide 'ui/entrar' $entrar @{ 'X-Gravity' = '1' }) -eq 200)
Va 'y vuelve a abrir el puerto' ([bool](Get-NetFirewallRule -DisplayName 'Gravity SOC Servidor' -ErrorAction SilentlyContinue))
Va 'el servidor, con sus datos' ((Corre .\gravity-server.exe desinstalar --si --borrar-datos) -eq 0)
Va 'no queda nada' (Limpio)
Write-Host "RESULTADO: $(if ($script:mal) { "$($script:mal) FALLOS" } else { 'TODO BIEN' })"
exit [int]($script:mal -gt 0)
