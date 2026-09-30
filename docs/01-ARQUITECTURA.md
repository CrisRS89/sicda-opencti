# 01 — Arquitectura

Este documento es la referencia técnica: qué corre, cómo se conecta cada pieza, qué datos guarda y qué
pasa cuando algo falla.

---

## 1. Vista de contenedor (compose principal)

`docker-compose.yml` levanta **16 servicios**. Todos comparten la red de Compose
`sicda_default` y se hablan por nombre, no por IP.

```mermaid
flowchart TB
    subgraph NET["Red Docker: sicda_default"]
        direction TB
        WEB{{"opencti<br/>UI + API GraphQL<br/>:8080 (interno)"}}
        WRK["worker<br/>consumidor de la cola"]
        ES[("elasticsearch<br/>:9200<br/>GRAFO STIX 2.1")]
        RD[("redis<br/>:6379<br/>caché / pub-sub")]
        RMQ[["rabbitmq<br/>:5672 / mgmt :15672<br/>COLA DE TRABAJOS"]]
        S3[["silo / minio<br/>:9000<br/>ARCHIVOS"]]
    end

    HOST8082["Host: 127.0.0.1:8082"] --> WEB
    WEB --> ES
    WEB --> RD
    WEB --> S3
    WEB --> RMQ
    WRK <--> RMQ
    WRK --> ES
    WRK --> WEB

    subgraph CONN["Conectores (esperan a opencti healthy)"]
        C1["mitre"]
        C2["opencti (datasets)"]
        C3["export-file-stix / csv / txt"]
        C4["import-file-stix / document / yara / external-reference"]
        C5["analysis"]
    end
    CONN --> WEB

    subgraph FEEDS["Feeds CTI reales (compose aparte)"]
        F1["connector-cisa-kev"]
        F2["connector-threatfox"]
        F3["connector-urlhaus"]
    end
    FEEDS --> WEB
```

## 2. Servicios uno por uno

| Servicio | Imagen | Rol | Persistencia | Puerto en el host |
|---|---|---|---|---|
| `opencti` | `opencti/platform:7.260928.1` | Servidor Node: UI web, API GraphQL, motor de correlación, rules, reports | — | `127.0.0.1:8082 → 8080` |
| `worker` | `opencti/worker:7.260928.1` | Ejecuta los trabajos que OpenCTI encola | — | — |
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.19.21` | Almacén del grafo. Sin ES no hay plataforma | `sicda_esdata` | — |
| `redis` | `redis:8.10.1` | Caché y pub/sub internos | `sicda_redisdata` | — |
| `rabbitmq` | `rabbitmq:4.3-management` | Cola de trabajos (ingesta de conectores, tareas, exportaciones) | `sicda_amqpdata` | — |
| `minio` | `pgsty/silo:latest` | Almacenamiento S3: archivos, documentos importados, exportaciones | `sicda_s3data` | — (a propósito) |
| `connector-export-file-stix` | `opencti/connector-export-file-stix` | Exporta el grafo a STIX 2.1 | — | — |
| `connector-export-file-csv` | `opencti/connector-export-file-csv` | Exporta a CSV | — | — |
| `connector-export-file-txt` | `opencti/connector-export-file-txt` | Exporta a TXT | — | — |
| `connector-import-file-stix` | `opencti/connector-import-file-stix` | Importa STIX 2.1 / TAXII | — | — |
| `connector-import-document` | `opencti/connector-import-document` | Importa PDF/TXT/HTML y genera Observaciones | — | — |
| `connector-import-file-yara` | `opencti/connector-import-file-yara` | Importa reglas YARA | — | — |
| `connector-analysis` | `opencti/connector-import-document` | Análisis de documentos (tipo `INTERNAL_ANALYSIS`) | — | — |
| `connector-import-external-reference` | `opencti/connector-import-external-reference` | References externas | — | — |
| `connector-opencti` | `opencti/connector-opencti` | Vocabularios, identidades, ubicaciones estándar | — | — |
| `connector-mitre` | `opencti/connector-mitre` | Base MITRE ATT&CK | — | — |

**Feeds adicionales** (`sicda/docker-compose.feeds.yml`, 3 contenedores más):

| Servicio | Imagen | Qué trae |
|---|---|---|
| `connector-cisa-kev` | `opencti/connector-cisa-known-exploited-vulnerabilities:7.260928.1` | Vulnerabilidades con explotación confirmada (CISA) |
| `connector-threatfox` | `opencti/connector-threatfox:7.260928.1` | IoC recientes de malware (abuse.ch) |
| `connector-urlhaus` | `opencti/connector-urlhaus:7.260928.1` | URLs de distribución de malware (abuse.ch) |

> **Total: 19 contenedores.** El nombre de todos lleva el prefijo `sicda-`, que viene de
> `COMPOSE_PROJECT_NAME=sicda` en el `.env`. `backup_sicda.sh` depende de ese nombre.

## 3. Conexiones

### 3.1 Puertos publicados

Solo hay **un** puerto publicado, y está atado a la loopback:

```yaml
ports:
  - "127.0.0.1:${OPENCTI_PORT}:8080"   # 127.0.0.1:8082 → 8080 del contenedor
```

| Puerto | Quién lo usa | Cómo cambiarlo |
|---|---|---|
| `8082` en `127.0.0.1` | Navegador y los agentes SICDA | `OPENCTI_PORT` en `.env` |
| `15672` | RabbitMQ Management | **No** está publicado (a propósito) |

Para exponer la plataforma a la red local hay que cambiar `ports:` a `"${OPENCTI_PORT}:8080"` y poner un
reverse proxy con TLS adelante. Sin eso, `admin@sicda.local` queda accesible en claro a toda la LAN.

### 3.2 Rutas de red

```mermaid
sequenceDiagram
    autonumber
    participant U as Navegador
    participant O as OpenCTI :8082
    participant E as Elasticsearch
    participant R as Redis
    participant S as Silo
    participant A as Agente SICDA
    participant B as AbuseIPDB
    participant L as LLM

    A->>O: POST /graphql + Bearer <token del agente>
    O->>E: escribe/lee el grafo
    O->>R: caché + pub/sub
    O->>S: adjuntos y exportaciones
    A->>B: GET /api/v2/check (reputación de la IP)
    A->>L: análisis semántico del log
    U->>O: navegación (UI React)
    O-->>U: Knowledge, History, Reports
```

Resumen de tráfico:

| Origen | Destino | Protocolo | Puerto destino |
|---|---|---|---|
| Navegador | OpenCTI | HTTP | 8082 (publicado) |
| Agente SICDA | OpenCTI | GraphQL sobre HTTP | 8082 |
| Agente SICDA | AbuseIPDB | HTTPS | 443 (internet) |
| Agente SICDA | Gemini / Ollama | HTTPS / HTTP | 443 / 11434 |
| OpenCTI | Elasticsearch | HTTP | 9200 |
| OpenCTI | Redis | TCP | 6379 |
| OpenCTI | RabbitMQ | AMQP | 5672 |
| OpenCTI | Silo | S3 HTTP | 9000 |
| Conectores | OpenCTI | HTTP | 8080 (interno) |

### 3.3 Configuración: de dónde sale cada valor

| Origen | Variables | Consumido por |
|---|---|---|
| `.env` (raíz, secretos) | `OPENCTI_*`, `MINIO_*`, `RABBITMQ_*`, `CONNECTOR_*_ID`, `ELASTIC_MEMORY_SIZE` | Docker Compose (sustitución `${...}`) |
| `rabbitmq.conf` | Volumen de conexiones, memoria, dequeue | RabbitMQ (bind mount a `/etc/rabbitmq/rabbitmq.conf`) |
| `docker-compose.yml` | Nombres, `depends_on`, healthchecks, `NODE_OPTIONS` | Docker Compose |
| `sicda/.env.sicda` (secretos) | `OPENCTI_URL`, `SICDA_TOKEN_*`, `GEMINI_API_KEY`, `ABUSEIPDB_API_KEY` | `sicda_config.py` → todos los `.py` |
| Entorno | `SICDA_LLM`, `SICDA_LOG`, `SICDA_LOTE`, `SICDA_DESDE`, `SICDA_MODELO`, `SICDA_DELAY`, `SICDA_OLLAMA_MODELO`, `SICDA_UMBRAL_ABUSE` | `ciclo_sicda_completo.py`, `agente_validador.py` |

`sicda_config.py` es el **único** módulo que lee credenciales: ningún `.py` tiene secretos hardcodeados.

## 4. Arranque: qué hace `docker compose up -d`

El orden real lo impone `depends_on` + healthchecks:

1. **redis** arranca y responde `PING`.
2. **elasticsearch** levanta el nodo único (`discovery.type=single-node`, sin seguridad) y el healthcheck
   espera estado *yellow*. Es el paso lento: 60–120 s.
3. **silo/minio** y **rabbitmq** quedan *healthy*.
4. **opencti** recién entonces empieza a inicializar el grafo (`start_period: 180s`). Otros 60–120 s.
5. **worker** y los **conectores** arrancan cuando `opencti` está *healthy*.

Total esperado: **3 a 6 minutos** en el primer arranque. Arrancar y abrir la UI a los 20 s muestra un error
de conexión: es normal, todavía no terminó.

## 5. Volúmenes y qué se puede perder

| Volumen | Montado en | Contenido | Criticidad |
|---|---|---|---|
| `sicda_esdata` | `/usr/share/elasticsearch/data` | Índices del grafo STIX | **Crítico** |
| `sicda_s3data` | `/data` (silo) | Archivos, documentos importados, exportaciones | **Crítico** |
| `sicda_redisdata` | `/data` (redis) | Caché | Regenerable |
| `sicda_amqpdata` | `/var/lib/rabbitmq` | Cola y exchanges | Regenerable |

Consumo real medido en una instalación de escritorio con 2 semanas de uso
(3 feeds de CTI activos):

| Elemento | Tamaño |
|---|---|
| Imágenes Docker (24) | ~22 GB |
| `sicda_esdata` | ~540 MB |
| `sicda_redisdata` | ~130 MB |
| `sicda_amqpdata` | ~90 MB |
| `sicda_s3data` | ~13 MB |

```bash
# Ver el uso
docker volume ls --filter "label=com.docker.compose.project=sicda"
docker system df -v

# Dónde están los datos en el host
docker volume inspect sicda_esdata

# Tamaño de un volumen concreto
docker run --rm -v sicda_esdata:/d alpine du -sh /d
```

## 6. Ajustes respecto del compose oficial

El `docker-compose.yml` es el oficial de [`OpenCTI-Platform/docker`](https://github.com/OpenCTI-Platform/docker)
con estos cambios, todos justificados por recursos de escritorio:

| Cambio | Motivo | Cómo revertirlo |
|---|---|---|
| Imágenes pinneadas a `7.260928.1` (el oficial usa `:latest`) | Reproducibilidad: dos instalaciones no pueden diferir | Subir la versión en todas las imágenes **a la vez** (plataforma y `pycti`) |
| `NODE_OPTIONS=--max-old-space-size=2048` (oficial: 8096) | El oficial pide 12 GB solo entre ES y Node | Subir si la máquina tiene ≥ 16 GB libres |
| `ELASTIC_MEMORY_SIZE=2G` (oficial: 4G) | Ídem | Subir a 4G con 16 GB libres |
| `worker` replicas 3 → 1 | RAM | `deploy.replicas: 3` |
| Fuera `xtm-one`, `xtm-composer`, `rsa-key-generator`, `pgsql-xtm-one` | Composición multi-plataforma; SICDA no los usa, `xtm-composer` montaba `/var/run/docker.sock` | Volver a agregar el fragmento del compose oficial |
| `minio` sin puerto publicado | No se accede desde el host | Publicar `9000` y `9001` si hacés administration de objetos |
| Puerto `8082` en vez de `8080` | En esta PC el 8080 está ocupado por NextCloud | `OPENCTI_PORT` en `.env` **y** `OPENCTI_URL` en `sicda/.env.sicda` |

## 7. Actualizar de versión

OpenCTI versiona por **fecha**: `7.YYMMDD.N` (por ejemplo `7.260928.1`). No hay semver.

```bash
# 1. Ver qué versión estás
curl -s -H "Authorization: Bearer $(grep '^OPENCTI_ADMIN_TOKEN=' .env | cut -d= -f2)" \
     -H "Content-Type: application/json" \
     -d '{"query":"{about{version}}"}' http://localhost:8082/graphql

# 2. Backup antes de tocar nada
bash sicda/backup_sicda.sh

# 3. Cambiar TODAS las etiquetas de imagen a la misma versión nueva
#    (opencti/platform, opencti/worker, los 8 connector-*, y el compose de feeds)
#    y ALSO el pin de pycti en sicda/requirements.txt

# 4. Recrear
docker compose pull
docker compose up -d

# 5. Verificar y, si hace falta, regenerar tokens
cd sicda && ../.venv/bin/pip install -U "pycti==<VERSION_NUEVA>"
cd .. && python3 sicda/bootstrap_agentes.py --docker-env .env
```

Nunca actualices la plataforma y `pycti` a versiones distintas: la API GraphQL cambia entre builds.

## 8. Puntos de falla conocidos

| Síntoma | Causa | Ver |
|---|---|---|
| ES no arranca | `vm.max_map_count` bajo 262144 | [`06-FAQ-TROUBLESHOOTING.md`](06-FAQ-TROUBLESHOOTING.md) |
| OpenCTI queda `starting` para siempre | OOM: el heap de Node + ES se comen la RAM | Subir `ELASTIC_MEMORY_SIZE` o cerrar otros servicios |
| El conector MITRE queda en 0 objetos | Bug de `pycti` en el primer arranque | `docker compose restart connector-mitre` |
| `Missing mandatory attribute for vocabulary` | Índice de vocabulario dañado (apagado abrupto) | `sicda/diagnostico_vocabulario.py` |
| La UI abre pero no carga datos | Elasticsearch caído o reiniciándose | `docker compose ps elasticsearch` |
| Los agentes dicen `[Connection refused]` | `OPENCTI_URL` mal apuntada (p. ej. al 8080 de NextCloud) | `sicda/.env.sicda` |
