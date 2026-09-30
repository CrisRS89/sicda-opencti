#!/usr/bin/env bash
# Instalador de SICDA/OpenCTI para Linux (openSUSE, Ubuntu, Debian, Fedora, Arch).
# Idempotente: se puede volver a correr sin romper la instalación existente.
#
#   ./instalar.sh [--puerto N] [--feeds] [--sin-agentes] [--recalcular-secretos] [--sin-sysctl]
#                 [--con-ia-local] [--modelo-ia NOMBRE] [--sin-modelo-ia]
#
set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$RAIZ"

PUERTO=""
FEEDS=0
AGENTES=1
RECALC=0
HACER_SYSCTL=1
IA_LOCAL=0
MODELO_IA="qwen2.5:3b"
SIN_MODELO_IA=0
VERSION_PLATAFORMA="7.260928.1"
LIMITE_MAP="262144"

# ---------------------------------------------------------------- salida
BOLD=$'\033[1m'; VERDE=$'\033[0;32m'; AMARILLO=$'\033[0;33m'; ROJO=$'\033[0;31m'; FIN=$'\033[0m'
titulo() { printf '\n%s==> %s%s\n' "$BOLD" "$1" "$FIN"; }
ok()     { printf '  %s✔%s %s\n' "$VERDE" "$FIN" "$1"; }
aviso()  { printf '  %s!%s %s\n' "$AMARILLO" "$FIN" "$1"; }
error()  { printf '  %s✘ %s%s\n' "$ROJO" "$1" "$FIN" >&2; }
uso() {
  cat <<'EOF'
Uso: ./instalar.sh [opciones]

  --puerto N             Puerto donde se publica OpenCTI (default: el de .env.sample, 8082)
  --feeds                Levanta también los conectores de CTI (CISA KEV, ThreatFox, URLhaus)
  --sin-agentes          No crea las 4 cuentas de servicio de los agentes
  --recalcular-secretos  Regenera el .env desde cero. BORRA la clave de cifrado:
                         no usarlo si ya hay datos en el grafo.
  --sin-sysctl           No ajusta vm.max_map_count (Elasticsearch puede no arrancar)
  --con-ia-local         Instala Ollama y el modelo para que el ciclo corra sin
                         API keys (SICDA_LLM=ollama). Son ~1,4 GB + el modelo.
  --modelo-ia NOMBRE     Modelo local a descargar (default: qwen2.5:3b)
  --sin-modelo-ia        Con --con-ia-local, instala Ollama pero no baja el modelo
  -h, --help             Esta ayuda
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --puerto) [[ -z "${2:-}" ]] && { error "--puerto necesita un número"; exit 1; }; PUERTO="$2"; shift 2 ;;
    --puerto=*) PUERTO="${1#*=}"; shift ;;
    --feeds) FEEDS=1; shift ;;
    --sin-agentes) AGENTES=0; shift ;;
    --recalcular-secretos) RECALC=1; shift ;;
    --sin-sysctl) HACER_SYSCTL=0; shift ;;
    --con-ia-local) IA_LOCAL=1; shift ;;
    --modelo-ia) [[ -z "${2:-}" ]] && { error "--modelo-ia necesita un nombre de modelo"; exit 1; }; MODELO_IA="$2"; IA_LOCAL=1; shift 2 ;;
    --modelo-ia=*) MODELO_IA="${1#*=}"; IA_LOCAL=1; shift ;;
    --sin-modelo-ia) SIN_MODELO_IA=1; IA_LOCAL=1; shift ;;
    -h|--help) uso; exit 0 ;;
    *) error "Opción desconocida: $1"; uso; exit 1 ;;
  esac
done

# ---------------------------------------------------------------- 0. prerrequisitos
titulo "0/9  Verificando prerrequisitos"

comando() { command -v "$1" >/dev/null 2>&1; }
FALTAN=0

if ! comando docker; then
  error "Falta Docker. Instalalo con: sudo zypper install docker | apt install docker.io | dnf install docker | pacman -S docker"
  FALTAN=1
fi
if ! docker compose version >/dev/null 2>&1; then
  error "Falta 'docker compose' v2 (el plugin, no docker-compose)."
  FALTAN=1
fi
if ! docker info >/dev/null 2>&1; then
  error "No se puede hablar con el daemon de Docker. ¿Está corriendo y pertenecés al grupo 'docker'?"
  FALTAN=1
fi
if ! comando python3; then
  error "Falta python3 (3.10 o superior)."
  FALTAN=1
else
  if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)'; then
    error "python3 es demasiado viejo (hace falta 3.10+)."
    FALTAN=1
  fi
fi
if ! comando curl; then
  aviso "Falta curl: la verificación de salud va a usar docker en su lugar."
fi
[[ $FALTAN -eq 1 ]] && { echo; error "Faltan prerrequisitos. Corregí lo de arriba y volvé a correr el script."; exit 1; }

ok "Docker: $(docker --version)"
ok "Compose: $(docker compose version --short 2>/dev/null || echo 'v2')"
ok "Python:  $(python3 -V)"

LIBRE_GB=0
if [[ -r /proc/meminfo ]]; then
  LIBRE_KB=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
  LIBRE_GB=$(( LIBRE_KB / 1024 / 1024 ))
fi
if [[ $LIBRE_GB -ge 8 ]]; then
  ok "Memoria disponible: ${LIBRE_GB} GB"
elif [[ $LIBRE_GB -gt 0 ]]; then
  aviso "Sólo ${LIBRE_GB} GB de memoria libre. Elasticsearch necesita ~2 GB y el nodo Node otros ~2 GB:"
  aviso "cerrá otros servicios pesados o subí la swap antes de seguir."
else
  aviso "No pude medir la memoria disponible."
fi

# ---------------------------------------------------------------- 1. sysctl
titulo "1/9  Límite de memoria virtual de Elasticsearch"
ACTUAL=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
if [[ "$ACTUAL" -ge "$LIMITE_MAP" ]]; then
  ok "vm.max_map_count = $ACTUAL (ya está bien)"
elif [[ $HACER_SYSCTL -eq 0 ]]; then
  aviso "vm.max_map_count = $ACTUAL y pediste no tocarlo. Si Elasticsearch no arranca, subilo a mano."
else
  if sudo -n true 2>/dev/null; then
    sudo sysctl -w "vm.max_map_count=$LIMITE_MAP" >/dev/null
    ok "vm.max_map_count -> $LIMITE_MAP (temporal)"
  else
    aviso "Necesito sudo para subir vm.max_map_count. Probá:"
    aviso "  sudo sysctl -w vm.max_map_count=$LIMITE_MAP"
    aviso "  echo 'vm.max_map_count=$LIMITE_MAP' | sudo tee /etc/sysctl.d/99-opencti.conf"
  fi
  if [[ -w /etc/sysctl.d || -f /etc/sysctl.d/99-opencti.conf ]]; then
    if echo "vm.max_map_count=$LIMITE_MAP" | sudo tee /etc/sysctl.d/99-opencti.conf >/dev/null 2>&1; then
      ok "Persistido en /etc/sysctl.d/99-opencti.conf"
    fi
  fi
fi

# ---------------------------------------------------------------- 2. configuración
titulo "2/9  Configuración y secretos"

if [[ ! -f .env.sample ]]; then
  error "No encuentro .env.sample. ¿Estás en la raíz del proyecto?"
  exit 1
fi

generar_secretos() {
  python3 - "$1" <<'PY'
import base64, pathlib, secrets, sys, uuid
p = pathlib.Path(sys.argv[1]); t = p.read_text(encoding="utf-8")
def put(k, v):
    global t
    line = f"{k}={v}"
    out, replaced = [], False
    for l in t.splitlines():
        if l.split("=", 1)[0].strip() == k:
            out.append(line); replaced = True
        else:
            out.append(l)
    if not replaced:
        out.append(line)
    t = "\n".join(out) + "\n"
put("OPENCTI_ADMIN_TOKEN", str(uuid.uuid4()))
put("OPENCTI_ENCRYPTION_KEY", base64.b64encode(secrets.token_bytes(32)).decode())
put("OPENCTI_HEALTHCHECK_ACCESS_KEY", secrets.token_hex(16))
put("OPENCTI_ADMIN_PASSWORD", secrets.token_hex(8))
put("MINIO_ROOT_PASSWORD", secrets.token_hex(16))
put("RABBITMQ_DEFAULT_PASS", secrets.token_hex(16))
for k in ("CONNECTOR_URLHAUS_ID", "CONNECTOR_THREATFOX_ID", "CONNECTOR_CISA_KEV_ID"):
    put(k, str(uuid.uuid4()))
p.write_text(t, encoding="utf-8")
PY
}

if [[ $RECALC -eq 1 && -f .env ]]; then
  cp .env ".env.bak-$(date +%Y%m%d-%H%M%S)"
  aviso "El .env anterior quedó como .env.bak-*"
  cp .env.sample .env
  generar_secretos .env
  ok "Secretos regenerados (ojo: la clave de cifrado anterior ya no sirve)"
elif [[ -f .env ]]; then
  ok ".env ya existe: no lo toco"
  if grep -q '^OPENCTI_ADMIN_PASSWORD=cambiame$' .env; then
    aviso "La contraseña del admin sigue siendo 'cambiame'. Cambiala en .env si esta máquina es compartida."
  fi
  if grep -q '^OPENCTI_ADMIN_TOKEN=CambiMe' .env; then
    generar_secretos .env
    ok "Generé los secretos que faltaban en el .env existente"
  fi
else
  cp .env.sample .env
  generar_secretos .env
  ok ".env creado desde .env.sample con secretos aleatorios"
fi

if [[ -n "$PUERTO" ]]; then
  if grep -q '^OPENCTI_PORT=' .env; then
    sed -i "s/^OPENCTI_PORT=.*/OPENCTI_PORT=$PUERTO/" .env
  else
    echo "OPENCTI_PORT=$PUERTO" >> .env
  fi
  ok "Puerto de publicación: $PUERTO"
fi
chmod 600 .env

PUERTO_EF=$(sed -n 's/^OPENCTI_PORT=//p' .env | tail -1)
PUERTO_EF="${PUERTO_EF:-8082}"
ADMIN_EMAIL=$(sed -n 's/^OPENCTI_ADMIN_EMAIL=//p' .env | tail -1)
ADMIN_PASS=$(sed -n 's/^OPENCTI_ADMIN_PASSWORD=//p' .env | tail -1)
NOMBRE_PROY=$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env | tail -1)
NOMBRE_PROY="${NOMBRE_PROY:-sicda}"

# ---------------------------------------------------------------- 3. stack
titulo "3/9  Levantando el stack (19 contenedores, 3-6 minutos el primer arranque)"
docker compose up -d
ok "Contenedores creados"

# ---------------------------------------------------------------- 4. esperar healthy
titulo "4/9  Esperando que OpenCTI esté healthy"
CID=$(docker compose ps -q opencti)
if [[ -z "$CID" ]]; then
  error "El contenedor de opencti no existe. Mirá: docker compose logs opencti"
  exit 1
fi
for i in $(seq 1 72); do
  ESTADO=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$CID" 2>/dev/null || echo desconocido)
  case "$ESTADO" in
    healthy) ok "opencti healthy (tras $((i * 10)) s)"; break ;;
    exited|dead)
      error "El contenedor de opencti murió. Últimas líneas:"
      docker compose logs --tail=30 opencti >&2
      exit 1 ;;
  esac
  if [[ $((i % 6)) -eq 0 ]]; then printf '  ... %ss (estado: %s)\n' "$((i * 10))" "$ESTADO"; fi
  if [[ $i -eq 72 ]]; then
    error "opencti no llegó a healthy en 12 minutos. Mirá: docker compose logs opencti"
    exit 1
  fi
  sleep 10
done

# ---------------------------------------------------------------- 5. workaround pycti
titulo "5/9  Reiniciando los conectores con cuenta de servicio automática"
# Workaround del bug de pycti 7.260928.1: al auto-crear la cuenta de servicio, create_token()
# devuelve token_id/plaintext_token y el helper busca item["name"] -> KeyError 'name'.
docker compose restart connector-mitre connector-opencti >/dev/null 2>&1 || true
ok "connector-mitre y connector-opencti reiniciados"

# ---------------------------------------------------------------- 6. python
titulo "6/9  Entorno de Python"
if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
  ok "venv creado en .venv"
else
  ok "venv ya existía"
fi
.venv/bin/pip install --quiet --disable-pip-version-check --upgrade pip >/dev/null 2>&1 || true
if [[ -f sicda/requirements.txt ]]; then
  .venv/bin/pip install --quiet --disable-pip-version-check -r sicda/requirements.txt
  ok "Dependencias instaladas desde sicda/requirements.txt"
else
  .venv/bin/pip install --quiet --disable-pip-version-check "pycti==$VERSION_PLATAFORMA" google-genai pydantic requests fpdf2
  ok "Dependencias instaladas (pycti==$VERSION_PLATAFORMA)"
fi
PYCTI=$(.venv/bin/pip show pycti 2>/dev/null | awk '/^Version/ {print $2}')
[[ -n "$PYCTI" ]] && ok "pycti $PYCTI"

# ---------------------------------------------------------------- 7. agentes
if [[ $AGENTES -eq 1 ]]; then
  titulo "7/9  Creando los 4 agentes e importando las organizaciones SICDA"
  if [[ -f sicda/.env.sicda ]]; then
    aviso "Ya existía sicda/.env.sicda: se van a reemitir los tokens"
  fi
  ( cd sicda && ../.venv/bin/python bootstrap_agentes.py \
      --url "http://localhost:$PUERTO_EF" \
      --docker-env ../.env \
      --bundle sicda_organizaciones_stix21.json )
  chmod 600 sicda/.env.sicda
  ok "Tokens de los agentes en sicda/.env.sicda (permisos 600)"
else
  titulo "7/9  Agentes: omitido (--sin-agentes)"
  aviso "Cuando quieras: cd sicda && ../.venv/bin/python bootstrap_agentes.py --url http://localhost:$PUERTO_EF --docker-env ../.env --bundle sicda_organizaciones_stix21.json"
fi

# ---------------------------------------------------------------- 8. feeds
if [[ $FEEDS -eq 1 ]]; then
  titulo "8/9  Conectores de CTI real (CISA KEV, ThreatFox, URLhaus)"
  bash sicda/agregar_feeds.sh
  ok "Feeds levantados. En 10-20 minutos el grafo se llena de IoC reales."
else
  titulo "8/9  Feeds de CTI: omitido"
  aviso "Para agregarlos: bash sicda/agregar_feeds.sh"
fi

# ---------------------------------------------------------------- 9. IA local
IA_LISTA=0
if [[ $IA_LOCAL -eq 1 ]]; then
  titulo "9/9  IA local para el ciclo (Ollama + modelo)"
  if [[ ! -f instalar_ia_local.sh ]]; then
    error "No encuentro instalar_ia_local.sh en $RAIZ"
    aviso "Descargalo del repo o instalá Ollama desde https://ollama.com/download"
  else
    ARG_IA=(--modelo "$MODELO_IA")
    [[ $SIN_MODELO_IA -eq 1 ]] && ARG_IA+=(--sin-modelo)
    # La plataforma ya está andando: si esto falla, no se cae la instalación.
    if bash instalar_ia_local.sh "${ARG_IA[@]}"; then
      IA_LISTA=1
      ok "IA local lista"
    else
      error "Falló la instalación de la IA local."
      aviso "No afecta a OpenCTI: la plataforma quedó instalada y usable."
      aviso "Reintentá cuando quieras:  ./instalar_ia_local.sh"
    fi
  fi
else
  titulo "9/9  IA local: omitido"
  aviso "Para que el ciclo corra sin API keys:  ./instalar.sh --con-ia-local"
fi

# ---------------------------------------------------------------- resumen
printf '\n%s%s INSTALACIÓN COMPLETADA %s\n' "$BOLD" "$VERDE" "$FIN"
cat <<EOF

  Interfaz web   http://localhost:$PUERTO_EF
  Usuario        $ADMIN_EMAIL
  Contraseña     $ADMIN_PASS
  (están en .env; cambiá la contraseña desde la UI si la máquina es compartida)

  Estado         docker compose ps
  Logs           docker compose logs -f opencti

  Correr el ciclo de agentes
    cd sicda
    ../.venv/bin/python agente_explorador.py
    ../.venv/bin/python agente_validador.py
    ../.venv/bin/python agente_analista.py
    ../.venv/bin/python agente_respondedor.py
    cd ..

  Verificación   http://localhost:$PUERTO_EF  ->  login  ->  Observations > Indicators (Confidence = 85)
  Documentación  docs/07-VERIFICACION.md
  Problemas      docs/06-FAQ-TROUBLESHOOTING.md
EOF

if [[ $IA_LISTA -eq 1 ]]; then
cat <<EOF

  IA local lista ($MODELO_IA)
    El ciclo puede correr SIN API keys, con tu modelo local:

      cd sicda
      SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py
      cd ..

    El script elige solo el modelo más chico que tengas descargado.
EOF
else
cat <<'EOF'

  IA local        no instalada. Para correr el ciclo sin API keys:
                  ./instalar_ia_local.sh
                  (después: cd sicda && SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py)
EOF
fi
