#!/usr/bin/env bash
# Respaldo completo del stack SICDA/OpenCTI para compartir. Uso: ~/opencti-project-scripts/sicda/backup_sicda.sh
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
CID=$(docker ps -aqf "name=sicda-opencti-1" | head -1)
[[ -n "$CID" ]] || { echo "[-] No encuentro sicda-opencti-1"; exit 1; }
DIR=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$CID")
PROY=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$CID")
NOMBRE="sicda_backup_$(date +%F_%H%M)"; OUT="$HOME/$NOMBRE"; mkdir -p "$OUT/volumenes"
cd "$DIR"

# Versión exacta de la plataforma (para fijar imágenes y que el compañero no baje otra 'latest')
TOK=$(docker exec sicda-opencti-1 printenv APP__ADMIN__TOKEN)
# La URL sale del propio .env del compose: el puerto no siempre es el 8080
# (en esta maquina es 8082 porque NextCloud ocupa el 8080).
PUERTO=$(sed -n 's/^OPENCTI_PORT=//p' .env | tail -1)
URL="http://localhost:${PUERTO:-8080}"
VER=$(curl -s -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
      -d '{"query":"{about{version}}"}' "$URL/graphql" | grep -oP '"version":"\K[^"]+' || true)
echo "[*] OpenCTI versión: ${VER:-desconocida}"

echo "[*] Deteniendo el stack para una copia consistente..."
docker compose stop

for v in $(docker volume ls -q --filter "label=com.docker.compose.project=$PROY"); do
  echo "[*] Respaldando volumen $v"
  docker run --rm -v "$v":/data:ro -v "$OUT/volumenes":/backup alpine tar czf "/backup/${v#${PROY}_}.tar.gz" -C /data .
done

echo "[*] Levantando de nuevo tu stack..."
docker compose start

cp docker-compose.yml rabbitmq.conf "$OUT/"
[[ -n "$VER" ]] && sed -i -E "s#(image: opencti/[a-z0-9-]+):latest#\1:$VER#" "$OUT/docker-compose.yml"
# .env va aparte: contiene secretos (token admin, clave de cifrado, contraseñas)
cp .env "$OUT/.env.SECRETO"
# scripts sin credenciales personales
rsync -a --exclude '.env.sicda' --exclude '__pycache__' --exclude 'reportes_oficiales_pdf' "$AQUI/" "$OUT/sicda/"
cp "$AQUI/restaurar_sicda.sh" "$OUT/"
echo "$PROY" > "$OUT/PROYECTO"; echo "${VER:-}" > "$OUT/VERSION"

cd "$HOME"
tar cf "$NOMBRE.tar" --exclude "$NOMBRE/.env.SECRETO" "$NOMBRE"
cp "$OUT/.env.SECRETO" "$HOME/$NOMBRE.env.SECRETO"
sha256sum "$NOMBRE.tar" > "$NOMBRE.tar.sha256"
echo
echo "[+] Listo:"
ls -lh "$HOME/$NOMBRE.tar" "$HOME/$NOMBRE.env.SECRETO" "$HOME/$NOMBRE.tar.sha256"
echo "    Compartí el .tar y el .sha256 por un canal; el .env.SECRETO por OTRO canal cifrado."
