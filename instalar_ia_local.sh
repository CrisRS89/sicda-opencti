#!/usr/bin/env bash
# Instalador de la IA local que usa SICDA: Ollama + el modelo del ciclo.
#
# Idempotente: si Ollama ya está instalado y andando, no lo toca; sólo se ocupa de
# que el modelo esté descargado. Nunca pide sudo: instala en tu usuario.
#
#   ./instalar_ia_local.sh [--modelo NOMBRE] [--prefijo RUTA] [--version vX.Y.Z]
#                          [--sin-modelo] [--reinstalar] [-h|--help]
#
# Para qué: el ciclo SICDA puede correr con `SICDA_LLM=ollama` en lugar de Gemini,
# así no hace falta ninguna API key ni conexión a internet en tiempo de ejecución.
set -euo pipefail

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

MODELO="qwen2.5:3b"          # el que usa SICDA: 3B rinde bien y no satura la RAM
PREFIJO="$HOME/Aplicaciones"
VERSION=""
SIN_MODELO=0
REINSTALAR=0
PUERTO_API="11434"
ANFITRION_API="127.0.0.1"
URL_API="http://localhost:${PUERTO_API}"

# ---------------------------------------------------------------- salida
BOLD=$'\033[1m'; VERDE=$'\033[0;32m'; AMARILLO=$'\033[0;33m'; ROJO=$'\033[0;31m'; FIN=$'\033[0m'
titulo() { printf '\n%s==> %s%s\n' "$BOLD" "$1" "$FIN"; }
ok()     { printf '  %s✔%s %s\n' "$VERDE" "$FIN" "$1"; }
aviso()  { printf '  %s!%s %s\n' "$AMARILLO" "$FIN" "$1"; }
error()  { printf '  %s✘ %s%s\n' "$ROJO" "$1" "$FIN" >&2; }
uso() {
  cat <<EOF
Uso: ./instalar_ia_local.sh [opciones]

  --modelo NOMBRE   Modelo a descargar (default: $MODELO)
  --prefijo RUTA    Dónde instalar Ollama (default: $PREFIJO/ollama-<version>)
  --version vX.Y.Z  Versión exacta de Ollama. Sin esto, se instala la última.
  --sin-modelo      Instala Ollama pero no descarga el modelo
  --reinstalar      Reinstala aunque ya esté presente
  -h, --help        Esta ayuda

Notas:
  * No hace falta ser root: se instala en tu usuario y el servicio es de systemd --user.
  * Si ya tenés Ollama (del sistema, de snap, de brew o en otro lado), lo reutiliza tal cual.
  * Los modelos quedan en <prefijo>/models, NO en ~/.ollama. Si hacés 'ollama pull' a mano
    sin exportar OLLAMA_MODELS, la descarga va a ~/.ollama y el servicio no la ve.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --modelo) MODELO="${2:-}"; shift 2 ;;
    --modelo=*) MODELO="${1#*=}"; shift ;;
    --prefijo) PREFIJO="${2:-}"; shift 2 ;;
    --prefijo=*) PREFIJO="${1#*=}"; shift ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --sin-modelo) SIN_MODELO=1; shift ;;
    --reinstalar) REINSTALAR=1; shift ;;
    -h|--help) uso; exit 0 ;;
    *) error "Opción desconocida: $1"; uso; exit 1 ;;
  esac
done

comando() { command -v "$1" >/dev/null 2>&1; }
LIBRE_GB=0
if [[ -r /proc/meminfo ]]; then
  LIBRE_KB=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
  LIBRE_GB=$(( LIBRE_KB / 1024 / 1024 ))
fi

# ---------------------------------------------------------------- 1. ¿ya está Ollama?
titulo "1/5  Buscando una instalación de Ollama"

BINARIO=""
RUTA_INSTALACION=""      # vacío si Ollama ya estaba antes
NUEVA_INSTALACION=0
for candidato in \
    "$(comando ollama && command -v ollama)" \
    "$HOME/.local/bin/ollama" \
    "/usr/local/bin/ollama" \
    "/opt/ollama/bin/ollama" \
    "$HOME"/Aplicaciones/*/bin/ollama \
    "$HOME"/Aplicaciones/*/ollama \
    "/snap/bin/ollama" \
    "/opt/homebrew/bin/ollama" ; do
  if [[ -n "${candidato:-}" && -x "$candidato" ]]; then BINARIO="$candidato"; break; fi
done

if [[ -n "$BINARIO" && $REINSTALAR -eq 0 ]]; then
  ok "Encontrado: $BINARIO"
  ok "Versión: $("$BINARIO" --version 2>&1 | head -1)"
else
  aviso "No encontré Ollama: se va a instalar (no hace falta sudo)."
fi

# ---------------------------------------------------------------- 2. instalar si falta
if [[ -z "$BINARIO" ]]; then
  titulo "2/5  Descargando e instalando Ollama"

  if ! comando zstd && ! tar --help 2>&1 | grep -q zstd; then
    error "Hace falta 'zstd' para descomprimir el paquete de Ollama."
    error "Instalalo con: sudo zypper install zstd | sudo apt install zstd | sudo dnf install zstd | sudo pacman -S zstd"
    exit 1
  fi

  case "$(uname -m)" in
    x86_64|amd64) ARQ="amd64" ;;
    aarch64|arm64) ARQ="arm64" ;;
    *) error "Arquitectura no soportada por este script: $(uname -m). Usá el instalador oficial de https://ollama.com/download"; exit 1 ;;
  esac

  if [[ -n "$VERSION" ]]; then
    ETIQUETA="${VERSION#v}"
    URL="https://github.com/ollama/ollama/releases/download/v${ETIQUETA}/ollama-linux-${ARQ}.tar.zst"
  else
    ETIQUETA="latest"
    URL="https://github.com/ollama/ollama/releases/latest/download/ollama-linux-${ARQ}.tar.zst"
  fi

  comando curl || { error "Falta curl."; exit 1; }
  # El temporal va junto al destino, NO en /tmp: en muchos equipos /tmp es un tmpfs
  # (RAM) y 1,4 GB ahí revientan la memoria o llenan el disco de arranque.
  mkdir -p "$PREFIJO"
  TMP="$(mktemp -d "$PREFIJO/.ollama-instalacion-XXXXXX")"
  # shellcheck disable=SC2064
  trap "rm -rf '$TMP'" EXIT

  aviso "Descargando ~1,4 GB (incluye las librerías de GPU). (aguanta un rato)..."
  if ! curl -fL --progress-bar -o "$TMP/ollama.tar.zst" "$URL"; then
    error "Falló la descarga de $URL"
    exit 1
  fi
  ok "Descargado: $(du -h "$TMP/ollama.tar.zst" | cut -f1)"

  # Verificación de integridad: el digest oficial lo publica la API de GitHub.
  ESPERADO=""
  if [[ "$ETIQUETA" != "latest" ]] && comando python3; then
    ESPERADO="$(curl -fsS "https://api.github.com/repos/ollama/ollama/releases/tags/v${ETIQUETA}" 2>/dev/null | python3 -c "
import sys, json
for a in json.load(sys.stdin).get('assets', []):
    if a['name'] == 'ollama-linux-${ARQ}.tar.zst':
        print((a.get('digest') or '').removeprefix('sha256:'))
" 2>/dev/null || true)"
  fi
  REAL="$(sha256sum "$TMP/ollama.tar.zst" | cut -d' ' -f1)"
  if [[ -n "$ESPERADO" ]]; then
    [[ "$ESPERADO" == "$REAL" ]] || { error "SHA-256 no coincide: esperaba $ESPERADO, obtuve $REAL"; exit 1; }
    ok "SHA-256 verificado contra el digest oficial."
  else
    aviso "No pude verificar el SHA-256 (o no hay digest para esta versión). SHA-256 local: ${REAL:0:16}…"
  fi

  mkdir -p "$TMP/extraido"
  aviso "Extrayendo…"
  if ! tar --zstd -xf "$TMP/ollama.tar.zst" -C "$TMP/extraido" 2>/dev/null; then
    error "Falló la extracción. Probá: sudo apt install zstd   (o instalá 'zstd' y volvé a correr)"
    exit 1
  fi

  VER_LOCAL="$("$TMP/extraido/bin/ollama" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  VER_LOCAL="${VER_LOCAL:-${ETIQUETA}}"
  DESTINO="$PREFIJO/ollama-$VER_LOCAL"
  if [[ -e "$DESTINO" && $REINSTALAR -eq 0 ]]; then
    error "$DESTINO ya existe. Usá --reinstalar para reemplazarlo."
    exit 1
  fi
  mkdir -p "$PREFIJO"
  rm -rf "$DESTINO"
  mv "$TMP/extraido" "$DESTINO"
  ok "Instalado en $DESTINO (v$VER_LOCAL)"

  mkdir -p "$HOME/.local/bin"
  ln -sf "$DESTINO/bin/ollama" "$HOME/.local/bin/ollama"
  ok "Enlace: $HOME/.local/bin/ollama"

  BINARIO="$HOME/.local/bin/ollama"
  RUTA_INSTALACION="$DESTINO"
  NUEVA_INSTALACION=1

  # Servicio systemd de usuario: sobrevive reinicios sin pedir sudo.
  titulo "3/5  Creando el servicio de systemd (usuario)"
  UNIDAD="$HOME/.config/systemd/user/ollama.service"
  mkdir -p "$HOME/.config/systemd/user"
  if [[ -f "$UNIDAD" ]]; then
    aviso "Ya existía $UNIDAD: lo dejo como está."
  else
    cat > "$UNIDAD" <<EOF
[Unit]
Description=Ollama (IA local para SICDA)
After=network-online.target

[Service]
Type=simple
ExecStart="$DESTINO/bin/ollama" serve
Environment="OLLAMA_MODELS=$DESTINO/models"
Environment="OLLAMA_HOST=${ANFITRION_API}:${PUERTO_API}"
Environment="OLLAMA_KEEP_ALIVE=5m0s"
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
    ok "Unidad creada: $UNIDAD"
  fi
fi

# ---------------------------------------------------------------- 3. el servicio está vivo?
if [[ $NUEVA_INSTALACION -eq 1 ]]; then
  titulo "3/5  Arrancando el servicio"
else
  titulo "3/5  Verificando que el servicio esté vivo"
fi

if ! curl -fsS "${URL_API}/api/version" >/dev/null 2>&1; then
  if systemctl --user status ollama >/dev/null 2>&1 || [[ -f "$HOME/.config/systemd/user/ollama.service" ]]; then
    systemctl --user daemon-reload
    systemctl --user enable --now ollama >/dev/null 2>&1 || aviso "systemctl --user enable falló; el servicio quedó MANUAL."
  elif systemctl is-active ollama >/dev/null 2>&1; then
    :
  else
    aviso "Levantando ollama serve a mano en segundo plano (log en /tmp/ollama-sicda.log)"
    OLLAMA_MODELS="$(dirname "$(dirname "$(readlink -f "$BINARIO")")")/models" \
      nohup "$BINARIO" serve >/tmp/ollama-sicda.log 2>&1 &
    sleep 3
  fi
fi

ESPERA=0
until curl -fsS "${URL_API}/api/version" >/dev/null 2>&1; do
  ESPERA=$(( ESPERA + 1 ))
  [[ $ESPERA -gt 30 ]] && { error "La API de Ollama no respondió en ${PUERTO_API}. Mirá: journalctl --user -u ollama -n 30 | tail -20"; exit 1; }
  sleep 1
done
ok "API viva en ${URL_API} — Ollama $("$(command -v ollama || echo "$BINARIO")" --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"

# ---------------------------------------------------------------- 4. el modelo
if [[ $SIN_MODELO -eq 1 ]]; then
  titulo "4/5  Descarga del modelo: omitida (--sin-modelo)"
else
  titulo "4/5  Descargando el modelo $MODELO"
  if curl -fsS "${URL_API}/api/tags" 2>/dev/null | grep -q "\"$MODELO\""; then
    ok "El modelo $MODELO ya está descargado."
  else
    aviso "Puede tardar varios minutos. Los modelos quedan junto a la instalación, no en ~/.ollama."
    if ! "$BINARIO" pull "$MODELO"; then
      error "Falló la descarga del modelo $MODELO"
      exit 1
    fi
    ok "Modelo $MODELO descargado."
  fi
fi

# ---------------------------------------------------------------- 5. verificar
titulo "5/5  Verificando"
LISTA="$(curl -fsS "${URL_API}/api/tags" 2>/dev/null | python3 -c "
import sys, json
for m in json.load(sys.stdin).get('models', []):
    print(f\"  {m['name']}  ({round(m.get('size',0)/1e9,2)} GB)\")
" 2>/dev/null || true)"
if [[ -n "$LISTA" ]]; then
  echo "  Modelos instalados:"
  echo "$LISTA"
else
  aviso "No pude leer la lista de modelos (¿falta python3?)."
fi

if [[ $LIBRE_GB -ge 6 ]]; then
  ok "Memoria disponible: ${LIBRE_GB} GB (alcanza para un 3B sin swap)"
elif [[ $LIBRE_GB -ge 3 ]]; then
  aviso "Memoria disponible: ${LIBRE_GB} GB — un 3B anda, pero un 7B va a swap y tarda mucho."
else
  aviso "Memoria disponible: ${LIBRE_GB} GB — cerrá NextCloud/Ollama antes de correr el ciclo, o el modelo va a swap."
fi

# ---------------------------------------------------------------- listo
cat <<EOF

${BOLD}Listo.${FIN} La IA local quedó instalada y con el modelo ${MODELO}.

Para correr el ciclo SICDA con IA local (desde el directorio sicda/):

    SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py

El script elige solo el modelo más chico que tengas descargado, así que no hace
falta pasar nada más. Si querés forzar uno:

    SICDA_LLM=ollama SICDA_OLLAMA_MODELO=qwen2.5:3b ../.venv/bin/python ciclo_sicda_completo.py

Detalles:
    Binario   $BINARIO
    Modelos   $(dirname "$(dirname "$(readlink -f "$BINARIO")")")/models
    Servicio  systemctl --user {status,start,stop,restart} ollama
    API       ${URL_API}

EOF

if [[ $NUEVA_INSTALACION -eq 1 ]]; then
  cat <<EOF
Para desinstalar lo que instaló este script:

    systemctl --user disable --now ollama
    rm -rf "$RUTA_INSTALACION" ~/.config/systemd/user/ollama.service ~/.local/bin/ollama

EOF
fi
