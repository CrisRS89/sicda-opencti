#!/usr/bin/env bash
# Restaura un respaldo SICDA en otra PC. Uso: ./restaurar_sicda.sh /ruta/al/.env.SECRETO
set -euo pipefail
cd "$(dirname "$0")"
[[ -f "${1:-}" ]] || { echo "Uso: $0 /ruta/al/archivo.env.SECRETO"; exit 1; }
cp "$1" .env
PROY=$(cat PROYECTO)
grep -q "^COMPOSE_PROJECT_NAME=" .env || echo "COMPOSE_PROJECT_NAME=$PROY" >> .env
sudo sysctl -w vm.max_map_count=262144 >/dev/null   # requerido por Elasticsearch

echo "[*] Creando contenedores y volúmenes vacíos..."
docker compose -p "$PROY" pull
docker compose -p "$PROY" up --no-start
for f in volumenes/*.tar.gz; do
  v="${PROY}_$(basename "$f" .tar.gz)"
  echo "[*] Restaurando $v"
  docker run --rm -v "$v":/data -v "$PWD/volumenes":/backup alpine sh -c "rm -rf /data/* /data/..?* /data/.[!.]* 2>/dev/null; tar xzf /backup/$(basename "$f") -C /data"
done
docker compose -p "$PROY" up -d
echo "[+] Restaurado. En 3-5 min: http://localhost:8080 (mismo usuario/contraseña admin que el original)."
echo "    Para los agentes: python3 sicda/bootstrap_agentes.py --docker-env .env  (genera tokens nuevos)"
