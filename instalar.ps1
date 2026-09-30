<#
.SYNOPSIS
    Instalador de SICDA/OpenCTI para Windows (Docker Desktop + WSL2) y PowerShell 7 en Linux.

.DESCRIPTION
    Verifica prerrequisitos, genera los secretos, levanta el stack, espera que OpenCTI
    este healthy, crea el venv de Python, crea las 4 cuentas de servicio de los agentes
    e importa las organizaciones SICDA. Es idempotente.

.EXAMPLE
    .\instalar.ps1
    .\instalar.ps1 -Puerto 8082 -Feeds
    .\instalar.ps1 -SinAgentes
#>
[CmdletBinding()]
param(
    [string] $Puerto,
    [switch] $Feeds,
    [switch] $SinAgentes,
    [switch] $RecalcularSecretos,
    [switch] $SinSysctl
)

$ErrorActionPreference = 'Stop'
$raiz = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $raiz

$VERSION_PLATAFORMA = '7.260928.1'
$LIMITE_MAP = 262144

function Titulo($t) { Write-Host "`n==> $t" -ForegroundColor Cyan }
function Ok($t)     { Write-Host "  [OK] $t" -ForegroundColor Green }
function Aviso($t)  { Write-Host "  [!]  $t" -ForegroundColor Yellow }
function Error_($t) { Write-Host "  [X]  $t" -ForegroundColor Red }

function Get-Python {
    foreach ($c in @('python3', 'python')) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) {
            $v = & $cmd.Source -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>$null
            if ($v) { return $cmd.Source }
        }
    }
    return $null
}

function Get-RandomHex([int] $bytes) {
    $b = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-RandomBase64([int] $bytes) {
    $b = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    return [Convert]::ToBase64String($b)
}

function Set-EnvValue([string] $archivo, [string] $clave, [string] $valor) {
    $lineas = Get-Content $archivo
    $salida = New-Object System.Collections.Generic.List[string]
    $reemplazado = $false
    foreach ($l in $lineas) {
        if ($l -match "^\s*$([regex]::Escape($clave))\s*=") { $salida.Add("$clave=$valor"); $reemplazado = $true }
        else { $salida.Add($l) }
    }
    if (-not $reemplazado) { $salida.Add("$clave=$valor") }
    Set-Content -Path $archivo -Value $salida -Encoding utf8
}

function Generar-Secretos([string] $archivo) {
    Set-EnvValue $archivo 'OPENCTI_ADMIN_TOKEN'          ([guid]::NewGuid().ToString())
    Set-EnvValue $archivo 'OPENCTI_ENCRYPTION_KEY'        (Get-RandomBase64 32)
    Set-EnvValue $archivo 'OPENCTI_HEALTHCHECK_ACCESS_KEY' (Get-RandomHex 16)
    Set-EnvValue $archivo 'OPENCTI_ADMIN_PASSWORD'         (Get-RandomHex 8)
    Set-EnvValue $archivo 'MINIO_ROOT_PASSWORD'           (Get-RandomHex 16)
    Set-EnvValue $archivo 'RABBITMQ_DEFAULT_PASS'         (Get-RandomHex 16)
    Set-EnvValue $archivo 'CONNECTOR_URLHAUS_ID'          ([guid]::NewGuid().ToString())
    Set-EnvValue $archivo 'CONNECTOR_THREATFOX_ID'        ([guid]::NewGuid().ToString())
    Set-EnvValue $archivo 'CONNECTOR_CISA_KEV_ID'         ([guid]::NewGuid().ToString())
}

# ------------------------------------------------------------------ 0. prerrequisitos
Titulo '0/8  Verificando prerrequisitos'
$faltan = $false

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Error_ 'Falta Docker. En Windows: instala Docker Desktop (backend WSL2). En Linux: sudo zypper install docker'
    $faltan = $true
}
if (Get-Command docker -ErrorAction SilentlyContinue) {
    $verCompose = & docker compose version --short 2>$null
    if (-not $verCompose) { Error_ 'Falta el plugin "docker compose" v2.'; $faltan = $true }
    & docker info *> $null
    if ($LASTEXITCODE -ne 0) { Error_ 'No se puede hablar con el daemon de Docker (esta corriendo Docker Desktop?)'; $faltan = $true }
}
$py = Get-Python
if (-not $py) { Error_ 'Falta Python 3.10+ (en Windows: python.org, marcá "Add to PATH")'; $faltan = $true }
if ($faltan) {
    Write-Host ''
    Error_ 'Faltan prerrequisitos. Corregilos y volve a correr el script.'
    Pop-Location
    exit 1
}

Ok "Docker: $(& docker --version)"
Ok "Compose: $verCompose"
Ok "Python: $(& $py -V)"

$esWindows = $true
if (Get-Variable IsWindows -ErrorAction SilentlyContinue) { $esWindows = $IsWindows }
$memLibreGB = 0
if ($esWindows) {
    $os = Get-CimInstance Win32_OperatingSystem
    $memLibreGB = [math]::Round($os.FreePhysicalMemory / 1MB)
    $memTotalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB)
    if ($esWindows) {
        $asignada = 0
        $wsl = Get-CimInstance Win32_ComputerSystem
        if ($wsl -and $wsl.TotalPhysicalMemory) { $asignada = [math]::Round($wsl.TotalPhysicalMemory / 1GB) }
    }
} else {
    $freeKB = (Get-Content /proc/meminfo | Select-String '^MemAvailable' | ForEach-Object { ($_ -split '\s+')[1] })
    $memLibreGB = [math]::Round($freeKB / 1MB)
}
if ($memLibreGB -ge 8)      { Ok "Memoria disponible: $memLibreGB GB" }
elseif ($memLibreGB -gt 0)  { Aviso "Solo $memLibreGB GB de memoria libre. Elasticsearch necesita ~2 GB y el nodo Node otros ~2 GB." }
else                        { Aviso 'No pude medir la memoria disponible.' }

# ------------------------------------------------------------------ 1. sysctl
Titulo '1/8  Limite de memoria virtual de Elasticsearch'
if ($esWindows) {
    Aviso 'En Windows no hay sysctl: Docker Desktop ya trae el valor correcto en su VM WSL2.'
    Aviso 'Si Elasticsearch se queja:  wsl -d docker-desktop -- sysctl -w vm.max_map_count=262144'
} elseif ($SinSysctl) {
    Aviso 'vm.max_map_count sin tocar (pediste -SinSysctl).'
} else {
    $actual = (Get-Content /proc/sys/vm/max_map_count -ErrorAction SilentlyContinue) ?? '0'
    if ([int]$actual -ge $LIMITE_MAP) {
        Ok "vm.max_map_count = $actual (ya esta bien)"
    } else {
        Aviso "vm.max_map_count = $actual. Elasticsearch no va a arrancar asi."
        Aviso "Corre:  sudo sysctl -w vm.max_map_count=$LIMITE_MAP"
        Aviso "        echo 'vm.max_map_count=$LIMITE_MAP' | sudo tee /etc/sysctl.d/99-opencti.conf"
    }
}

# ------------------------------------------------------------------ 2. configuracion
Titulo '2/8  Configuracion y secretos'
if (-not (Test-Path .env.sample)) { Error_ 'No encuentro .env.sample. Estas en la raiz del proyecto?'; Pop-Location; exit 1 }

if ($RecalcularSecretos -and (Test-Path .env)) {
    $copia = ".env.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item .env $copia
    Aviso "El .env anterior quedo como $copia"
    Copy-Item .env.sample .env
    Generar-Secretos .env
    Ok 'Secretos regenerados (ojo: la clave de cifrado anterior ya no sirve)'
} elseif (Test-Path .env) {
    Ok '.env ya existe: no lo toco'
    $contenido = Get-Content .env -Raw
    if ($contenido -match '(?m)^OPENCTI_ADMIN_PASSWORD=cambiame$') {
        Aviso "La contrasena del admin sigue siendo 'cambiame'. Cambiala en .env si esta maquina es compartida."
    }
    if ($contenido -match '(?m)^OPENCTI_ADMIN_TOKEN=CambiMe') {
        Generar-Secretos .env
        Ok 'Genere los secretos que faltaban en el .env existente'
    }
} else {
    Copy-Item .env.sample .env
    Generar-Secretos .env
    Ok '.env creado desde .env.sample con secretos aleatorios'
}

if ($Puerto) {
    Set-EnvValue .env 'OPENCTI_PORT' $Puerto
    Ok "Puerto de publicacion: $Puerto"
}
$puertoEf = ((Get-Content .env | Select-String '^OPENCTI_PORT=' | Select-Object -Last 1) -replace '^OPENCTI_PORT=', '').Trim()
if (-not $puertoEf) { $puertoEf = '8082' }
$adminMail = ((Get-Content .env | Select-String '^OPENCTI_ADMIN_EMAIL=' | Select-Object -Last 1) -replace '^OPENCTI_ADMIN_EMAIL=', '').Trim()
$adminPass = ((Get-Content .env | Select-String '^OPENCTI_ADMIN_PASSWORD=' | Select-Object -Last 1) -replace '^OPENCTI_ADMIN_PASSWORD=', '').Trim()

# ------------------------------------------------------------------ 3. stack
Titulo '3/8  Levantando el stack (19 contenedores, 3-6 minutos el primer arranque)'
& docker compose up -d
if ($LASTEXITCODE -ne 0) { Error_ 'docker compose up fallo'; Pop-Location; exit 1 }
Ok 'Contenedores creados'

# ------------------------------------------------------------------ 4. esperar healthy
Titulo '4/8  Esperando que OpenCTI este healthy'
$cid = (& docker compose ps -q opencti).Trim()
if (-not $cid) { Error_ 'El contenedor de opencti no existe. Mirá: docker compose logs opencti'; Pop-Location; exit 1 }
$esperado = $false
for ($i = 1; $i -le 72; $i++) {
    $estado = (& docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $cid 2>$null).Trim()
    if ($estado -eq 'healthy') { Ok "opencti healthy (tras $($i*10) s)"; $esperado = $true; break }
    if ($estado -in @('exited', 'dead')) { Error_ 'El contenedor de opencti murio. Ultimas lineas:'; & docker compose logs --tail=30 opencti; Pop-Location; exit 1 }
    if ($i % 6 -eq 0) { Write-Host "  ... $($i*10)s (estado: $estado)" }
    if ($i -eq 72) { Error_ 'opencti no llego a healthy en 12 minutos. Mirá: docker compose logs opencti'; Pop-Location; exit 1 }
    Start-Sleep -Seconds 10
}

# ------------------------------------------------------------------ 5. workaround pycti
Titulo '5/8  Reiniciando los conectores con cuenta de servicio automatica'
& docker compose restart connector-mitre connector-opencti *> $null
Ok 'connector-mitre y connector-opencti reiniciados'

# ------------------------------------------------------------------ 6. python
Titulo '6/8  Entorno de Python'
if ($esWindows) { $venvPy = Join-Path $raiz '.venv\Scripts\python.exe'; $flagVenv = '' }
else            { $venvPy = Join-Path $raiz '.venv/bin/python';       $flagVenv = '' }

if (-not (Test-Path $venvPy)) {
    & $py -m venv .venv
    Ok 'venv creado en .venv'
} else {
    Ok 'venv ya existia'
}
& $venvPy -m pip install --quiet --disable-pip-version-check --upgrade pip *> $null
if (Test-Path sicda/requirements.txt) {
    & $venvPy -m pip install --quiet --disable-pip-version-check -r sicda/requirements.txt
    Ok 'Dependencias instaladas desde sicda/requirements.txt'
} else {
    & $venvPy -m pip install --quiet --disable-pip-version-check "pycti==$VERSION_PLATAFORMA" google-genai pydantic requests fpdf2
    Ok "Dependencias instaladas (pycti==$VERSION_PLATAFORMA)"
}
$verPycti = (& $venvPy -m pip show pycti 2>$null | Select-String '^Version') -replace '^Version:\s*', ''
if ($verPycti) { Ok "pycti $verPycti" }

# ------------------------------------------------------------------ 7. agentes
if (-not $SinAgentes) {
    Titulo '7/8  Creando los 4 agentes e importando las organizaciones SICDA'
    if (Test-Path sicda/.env.sicda) { Aviso 'Ya existia sicda/.env.sicda: se van a reemitir los tokens' }
    Push-Location sicda
    & $venvPy bootstrap_agentes.py --url "http://localhost:$puertoEf" --docker-env ../.env --bundle sicda_organizaciones_stix21.json
    Pop-Location
    if ($esWindows) { & icacls sicda\.env.sicda /inheritance:r /grant:r "$($env:USERNAME):(R,W)" *> $null }
    Ok 'Tokens de los agentes en sicda/.env.sicda'
} else {
    Titulo '7/8  Agentes: omitido (-SinAgentes)'
    Aviso "Cuando quieras:  cd sicda ; ..\.venv\Scripts\python bootstrap_agentes.py --url http://localhost:$puertoEf --docker-env ../.env --bundle sicda_organizaciones_stix21.json"
}

# ------------------------------------------------------------------ 8. feeds
if ($Feeds) {
    Titulo '8/8  Conectores de CTI real (CISA KEV, ThreatFox, URLhaus)'
    if ($esWindows) { Aviso 'agregar_feeds.sh es un script bash: corré  bash sicda/agregar_feeds.sh  desde WSL, o: docker compose -f docker-compose.yml -f sicda/docker-compose.feeds.yml up -d' }
    else { & bash sicda/agregar_feeds.sh; Ok 'Feeds levantados. En 10-20 minutos el grafo se llena de IoC reales.' }
} else {
    Titulo '8/8  Feeds de CTI: omitido'
    Aviso 'Para agregarlos:  bash sicda/agregar_feeds.sh'
}

# ------------------------------------------------------------------ resumen
Write-Host ''
Write-Host '=== INSTALACION COMPLETADA ===' -ForegroundColor Green
Write-Host ''
Write-Host "  Interfaz web   http://localhost:$puertoEf"
Write-Host "  Usuario        $adminMail"
Write-Host "  Contrasena     $adminPass"
Write-Host '  (están en .env; cambiá la contraseña desde la UI si la máquina es compartida)'
Write-Host ''
Write-Host '  Estado         docker compose ps'
Write-Host '  Logs           docker compose logs -f opencti'
Write-Host ''
Write-Host '  Correr el ciclo de agentes'
Write-Host '    cd sicda'
if ($esWindows) { Write-Host '    .\.venv\Scripts\python.exe agente_explorador.py' }
else            { Write-Host '    ../.venv/bin/python agente_explorador.py' }
if ($esWindows) { Write-Host '    .\.venv\Scripts\python.exe agente_validador.py' }
else            { Write-Host '    ../.venv/bin/python agente_validador.py' }
if ($esWindows) { Write-Host '    .\.venv\Scripts\python.exe agente_analista.py' }
else            { Write-Host '    ../.venv/bin/python agente_analista.py' }
if ($esWindows) { Write-Host '    .\.venv\Scripts\python.exe agente_respondedor.py' }
else            { Write-Host '    ../.venv/bin/python agente_respondedor.py' }
Write-Host '    cd ..'
Write-Host ''
Write-Host "  Verificacion   http://localhost:$puertoEf -> login -> Observations > Indicators (Confidence = 85)"
Write-Host '  Documentacion  docs/07-VERIFICACION.md'
Write-Host '  Problemas      docs/06-FAQ-TROUBLESHOOTING.md'
Write-Host ''

Pop-Location
