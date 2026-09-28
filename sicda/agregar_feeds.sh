#!/usr/bin/env bash
# Agrega los feeds reales. Se puede ejecutar desde cualquier carpeta:
#   ~/opencti-project-scripts/sicda/agregar_feeds.sh
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
# No usar "ancestor=opencti/platform:latest": el compose principal pinea la
# imagen a una version concreta, asi que ese filtro no matchea nada.
CID=$(docker ps -qf "name=sicda-opencti" | head -1)
[[ -n "$CID" ]] || { echo "[-] OpenCTI no está corriendo."; exit 1; }
DIR=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$CID")
echo "[*] docker-compose detectado en: $DIR"
cd "$DIR"
for v in CONNECTOR_URLHAUS_ID CONNECTOR_THREATFOX_ID CONNECTOR_CISA_KEV_ID CONNECTOR_IMPORT_FILE_STIX_ID; do
  grep -q "^$v=." .env 2>/dev/null || { sed -i "/^$v=/d" .env; echo "$v=$(cat /proc/sys/kernel/random/uuid)" >> .env; echo "[+] $v generado"; }
done
docker compose -f docker-compose.yml -f "$AQUI/docker-compose.feeds.yml" up -d
echo "[+] Listo. Ver en OpenCTI: Data > Ingestion > Connectors"
