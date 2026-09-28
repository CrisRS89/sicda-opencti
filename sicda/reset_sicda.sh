#!/usr/bin/env bash
# Reset completo del stack OpenCTI + bootstrap SICDA. DESTRUYE todos los volúmenes.
# Uso: ./reset_sicda.sh /ruta/al/docker-compose   (default: directorio actual)
set -euo pipefail
DIR="${1:-.}"; cd "$DIR"
read -rp "[!] Esto borra ES, MinIO, Redis y RabbitMQ (docker compose down -v). Escribí RESET: " ok
[[ "$ok" == "RESET" ]] || { echo "Cancelado."; exit 1; }

docker compose down -v --remove-orphans
docker compose pull
docker compose up -d

echo "[*] Esperando que opencti quede healthy..."
for i in $(seq 1 90); do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q opencti)" 2>/dev/null || echo starting)
  [[ "$st" == "healthy" ]] && { echo "[+] OpenCTI healthy."; break; }
  sleep 10
  [[ $i -eq 90 ]] && { echo "[-] Timeout. Revisá: docker compose logs opencti"; exit 1; }
done
echo "[*] Siguiente paso:  python sicda/bootstrap_agentes.py --docker-env .env"
