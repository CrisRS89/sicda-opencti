# SICDA — Sistema Integrado de Ciberdefensa Activa (OpenCTI)

Plataforma de cyberinteligencia sobre [OpenCTI](https://www.opencti.io/) 7.260928.1,
con un ciclo de 4 agentes que extrae indicadores, los valida, emite informes STIX 2.1
y prepara la contramedida perimetral.

- **Plataforma:** OpenCTI `7.260928.1` (pythia/OpenCTI, imagenes pinneadas)
- **UI:** http://localhost:8082
- **Origen de los scripts:** proyecto compartido con Germán (`sicda/`)

## Arquitectura

```
                  ┌──────────────┐
   logs SIEM ───► │  EXPLORADOR  │ crea Indicator conf. 10-50 + related-to
                  └──────┬───────┘
                         ▼
                  ┌──────────────┐
                  │  VALIDADOR   │ sube confianza a 85 (AbuseIPDB o simulado)
                  └──────┬───────┘
                         ▼
                  ┌──────────────┐
                  │  ANALISTA    │ emite Report "Informe Técnico SICDA NN"
                  └──────┬───────┘
                         ▼
                  ┌──────────────┐
                  │ RESPONDEDOR  │ contramedida de perímetro (simulada)
                  └──────────────┘
```

Cada agente es una **cuenta de servicio** propia dentro del grupo `Connectors`, con su
propio token. La firma de cada uno queda registrada en la pestaña `History` de los objetos.

## Puesta en marcha

Requisitos: Docker + Compose v2, ~8 GB de RAM libres, Python 3.10+.

```bash
# 1. Elasticsearch necesita este límite de memoria virtual
sudo sysctl -w vm.max_map_count=262144        # ya persistido en /etc/sysctl.d/99-opencti.conf

# 2. Configuración: copiar la plantilla y generar los secretos
cp .env.sample .env
python3 - <<'EOF'
import uuid, secrets, base64, pathlib
p = pathlib.Path(".env"); t = p.read_text()
t = t.replace("OPENCTI_ADMIN_TOKEN=CambiMe_UUIDv4", f"OPENCTI_ADMIN_TOKEN={uuid.uuid4()}")
t = t.replace("OPENCTI_ENCRYPTION_KEY=CambiMe_Base64Key",
              "OPENCTI_ENCRYPTION_KEY=" + base64.b64encode(secrets.token_bytes(32)).decode())
t = t.replace("OPENCTI_HEALTHCHECK_ACCESS_KEY=cambiame", f"OPENCTI_HEALTHCHECK_ACCESS_KEY={secrets.token_hex(16)}")
for k in ("CONNECTOR_URLHAUS_ID", "CONNECTOR_THREATFOX_ID", "CONNECTOR_CISA_KEV_ID"):
    t = t.replace(f"{k}=CambiMe_UUIDv4", f"{k}={uuid.uuid4()}")
p.write_text(t)
EOF
chmod 600 .env

# 3. Levantar
docker compose up -d
docker compose ps          # esperar a que opencti esté (healthy)

# 4. Dependencias Python
python3 -m venv .venv
.venv/bin/pip install "pycti==7.260928.1" google-genai

# 5. Crear los 4 agentes + importar las organizaciones SICDA
cd sicda
../.venv/bin/python bootstrap_agentes.py --url http://localhost:8082 \
    --docker-env ../.env --bundle sicda_organizaciones_stix21.json
cd ..

# 6. Feeds CTI reales (URLhaus, ThreatFox, CISA KEV)
bash sicda/agregar_feeds.sh
```

Acceso: `admin@sicda.local` con la contraseña de `OPENCTI_ADMIN_PASSWORD` en tu `.env`.

## Correr los agentes

Siempre desde `sicda/` con el venv, que es donde `sicda_config.py` encuentra `.env.sicda`:

```bash
cd sicda
../.venv/bin/python agente_explorador.py    # Indicator conf. 30
../.venv/bin/python agente_validador.py     # sube a 85
../.venv/bin/python agente_analista.py      # Report STIX 2.1
../.venv/bin/python agente_respondedor.py   # regla de bloqueo (simulada)
```

El ciclo completo con IA (lee `siem_bulk_alerts.log`, usa Gemini u Ollama):

```bash
SICDA_LLM=gemini ../.venv/bin/python ciclo_sicda_completo.py
# Si te quedás sin cuota:  SICDA_DESDE=16 SICDA_LOTE=15 ../.venv/bin/python ciclo_sicda_completo.py
```

Variables para `ciclo_sicda_completo.py`: `SICDA_LOG`, `SICDA_LOTE`, `SICDA_DESDE`,
`SICDA_LLM` (`gemini`|`ollama`), `SICDA_MODELO`, `SICDA_DELAY`, `SICDA_OLLAMA_MODELO`.

## Claves de API (opcionales)

En `sicda/.env.sicda` (permisos 600, **nunca commitear**):

| Variable | Para qué | Sin ella |
|---|---|---|
| `ABUSEIPDB_API_KEY` | El Validador consulta el score real en AbuseIPDB | Modo `SIMULADO`: valida todo a 85 |
| `GEMINI_API_KEY` | Análisis semántico de logs en `ciclo_sicda_completo.py` | Usar `SICDA_LLM=ollama` (local) |

## Verificar que todo quedó bien

1. **Entities → Organizations** → `Dirección de Ciberdefensa del Ejército Argentino` → pestaña
   `Knowledge`: tienen que colgar los indicadores y los reportes.
2. **Observations → Indicators** → filtrar por `Confidence = 85` y por autor.
3. **Analyses → Reports** → el "Informe Técnico" con el indicador dentro.
4. Ficha de un indicador → **History**: se ve el cambio 30 → 85 con la firma del Validador.

## Mantenimiento

```bash
docker compose ps                       # estado
docker compose logs -f opencti          # log de la plataforma
docker compose restart                  # reiniciar
docker compose down                     # parar (conserva datos)
bash sicda/reset_sicda.sh .             # BORRA todos los volúmenes (pide confirmación)
```

**Backups** — `sicda/backup_sicda.sh` detiene el stack, exporta los volúmenes y arma un `.tar`
más un `.env.SECRETO` con las credenciales. El `.tar` y su `.sha256` se comparten por un canal;
**el `.env.SECRETO` va por otro canal cifrado, nunca junto al `.tar`**.

**Restaurar en otra PC** — pedirle a Germán `sicda_backup_<FECHA>.tar`, el `.tar.sha256` y el
`.env.SECRETO`, y correr `sicda/restaurar_sicda.sh <ruta/al/.env.SECRETO>`. Después:
`python3 sicda/bootstrap_agentes.py --docker-env .env` para emitir tokens nuevos.

## Notas de esta instalación

El `docker-compose.yml` es el oficial de
[OpenCTI-Platform/docker](https://github.com/OpenCTI-Platform/docker) con estos cambios, todos
por las restricciones de esta máquina (15 GB de RAM, NextCloud en el 8080):

| Cambio | Motivo |
|---|---|
| Imágenes pinneadas a `7.260928.1` (el oficial usa `:latest`) | Reproducibilidad |
| `NODE_OPTIONS` 8096 → 2048, `ELASTIC_MEMORY_SIZE` 4G → 2G | El oficial pide 12 GB solo en esos dos |
| `worker` replicas 3 → 1 | RAM |
| Fuera `xtm-one`, `xtm-composer`, `rsa-key-generator`, `pgsql-xtm-one` | Composición multi-plataforma; SICDA no los usa y `xtm-composer` montaba `/var/run/docker.sock` |
| `minio` sin puerto publicado | No se accede desde el host |
| Puerto `8082` en vez de `8080` | NextCloud ocupa el 8080 |

El puerto se cambia en `OPENCTI_PORT` dentro de `.env`. Si lo cambiás, actualizá también
`OPENCTI_URL` en `sicda/.env.sicda`.

### Troubleshooting

**Un conector no carga datos (ej. MITRE se queda en 0 attack patterns).**
Es el bug de pycti 7.260928.1: `create_token()` devuelve `token_id` y no trae `name`, y el helper
del conector itera buscando `item["name"]` cuando acaba de crear la cuenta de servicio
→ `KeyError: 'name'`. Solo pasa en el primer arranque; se arregla reiniciando:

```bash
docker compose restart connector-mitre connector-opencti
```

**Los scripts se conectan a NextCloud en vez de a OpenCTI.**
`localhost:8080` está hardcodeado en algunos scripts de origen. Pasá `--url http://localhost:8082`
o corregí `OPENCTI_URL` en `sicda/.env.sicda`.

## Documentación

- `docs/Guía de la interfaz de OpenCTI — SICDA.pdf` — recorrido por la UI, dónde ver el trabajo de cada agente
- `docs/Restauración del backup SICDA.pdf` — procedimiento de respaldo y restauración
