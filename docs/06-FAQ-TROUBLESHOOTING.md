# 06 — FAQ y troubleshooting

Errores reales de este proyecto, con su causa y su solución exacta. Si tu error no está acá, empieza por
`docker compose logs --tail=200 opencti` y por la [pestaña de verificación](07-VERIFICACION.md).

---

## Arranque e infraestructura

### `elasticsearch` no arranca: `max virtual memory areas vm.max_map_count [65530] is too low`

Elasticsearch mapea memoria en disco y necesita 262144 páginas virtuales.

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-opencti.conf
docker compose restart elasticsearch
```

En Windows/Docker Desktop: `wsl -d docker-desktop -- sysctl -w vm.max_map_count=262144`
(ver [`03-INSTALACION-WINDOWS.md` §7](03-INSTALACION-WINDOWS.md#7-vmmax_map_count-en-windows)).

### `elasticsearch` se reinicia en loop sin error claro

Suele ser memoria insuficiente.

```bash
docker stats --no-stream
docker compose logs elasticsearch | tail -50
```

Soluciones, en orden: cerrar otros servicios pesados; bajar `ELASTIC_MEMORY_SIZE` a `1G` en `.env`;
bajar `NODE_OPTIONS=--max-old-space-size=1024` en `docker-compose.yml`; o agregar swap.

### `opencti` reinicia en loop

```bash
docker compose logs opencti | grep -iE "heap|memory|fatal" | tail -20
```

Síntoma típico: `FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory`.
Es el heap de Node. Bajalo en `docker-compose.yml` (`NODE_OPTIONS=--max-old-space-size=1024`) o
liberá RAM en el host.

### `opencti` queda en `starting` para siempre

`start_period: 180s` más la inicialización del grafo: **es normal que tarde 3–6 minutos** en el primer
arranque. Si pasa de 12 minutos:

```bash
docker compose logs --tail=100 opencti
docker compose ps                      # ¿está Elasticsearch healthy?
```

OpenCTI no arranca hasta que `elasticsearch`, `redis`, `minio` y `rabbitmq` estén *healthy* (por
`depends_on: condition: service_healthy`). Si uno de esos no está healthy, los demás esperan.

### `permission denied while trying to connect to the Docker daemon`

```bash
sudo usermod -aG docker "$USER"
newgrp docker          # o cerrá la sesión y volvé a abrirla
docker ps
```

### La UI abre pero no carga datos

Casi siempre Elasticsearch reiniciándose o caído:

```bash
docker compose ps elasticsearch
docker compose logs --tail=50 elasticsearch
```

Si ES está bien y la UI sigue vacía, mirá el `worker`: es el que escribe en ES.

### `Exit 1` en el worker, o "token not valid"

El `OPENCTI_ADMIN_TOKEN` del `.env` no es el mismo con el que se inicializó la plataforma.

```bash
grep OPENCTI_ADMIN_TOKEN .env
docker exec sicda-opencti-1 printenv APP__ADMIN__TOKEN
```

Si difieren, lo correcto es volver a emitir los tokens de los agentes:

```bash
python3 sicda/bootstrap_agentes.py --docker-env .env
```

---

## Datos e indexación

### El conector MITRE no carga nada (0 attack patterns)

Bug de `pycti` 7.260928.1: al crear la cuenta de servicio, `create_token()` devuelve `token_id` y
`plaintext_token` (sin `name`), y el helper del conector itera `item["name"]` → `KeyError: 'name'`.
Pasa **sólo en el primer arranque**; se auto-repara reiniciando:

```bash
docker compose restart connector-mitre connector-opencti
```

Si sigue en 0, mirá el log: `docker compose logs --tail=100 connector-mitre`.

### `Missing mandatory attribute for vocabulary`

El índice de valores válidos de Elasticsearch quedó dañado (apagado abrupto, OOM). Todos los `create`
fallan.

```bash
cd sicda && ../.venv/bin/python diagnostico_vocabulario.py
```

El script compara lo que ve el admin contra lo que ve el agente y recrea los valores estándar que
faltan. Si dice *"el vocabulario existe pero el agente no lo ve"*, es un problema de permisos del grupo
del agente: sacá y volvé a meter la cuenta en el grupo `Connectors`.

### Faltan objetos en la UI después de correr un agente

Fijate en qué objeto estabas parado: los creados por el agente aparecen bajo
*Knowledge* de la organización objetivo, o filtrando por el autor en *Observations → Indicators*.
También comprobá que el filtro de confianza no esté activo.

---

## Agentes y scripts

### `agente_respondedor.py` tarda varios minutos (o parece colgado)

No está colgado: lista **todos** los indicadores con `confidence >= 85` con `getAll=True`, y con los
feeds de CTI encendidos hay cientos (cada IoC de ThreatFox/URLhaus validado entra en ese filtro).
Se puede tardar 2–5 minutos. Para una demo rápida, filtrá por autor o comentá el `getAll=True` y dejá
`first: 10`.

### `Found orphan containers (sicda-connector-urlhaus-1, ...)` al hacer `docker compose up`

Es **benigno**: esos tres contenedores vienen de `sicda/docker-compose.feeds.yml`, un segundo archivo de
compose que el principal no conoce. No los borres con `--remove-orphans` o perdés los feeds; si querés
que el aviso desaparezca, levantá siempre con los dos archivos:

```bash
docker compose -f docker-compose.yml -f sicda/docker-compose.feeds.yml up -d
```

### `[Connection refused]` / `No se puede establecer una conexión`

El agente no encuentra OpenCTI.

```bash
docker compose ps opencti
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8082/
grep OPENCTI_URL sicda/.env.sicda         # debe coincidir con OPENCTI_PORT del .env
```

El error clásico en esta máquina: `localhost:8080` apunta a **NextCloud**, no a OpenCTI (que está en el
8082). Pasá `--url http://localhost:8082` o corregí `OPENCTI_URL`.

### `[-] Falta la variable SICDA_TOKEN_...`

`bootstrap_agentes.py` no corrió, o corrió y no encuentra `sicda/.env.sicda`.

```bash
ls -l sicda/.env.sicda
cd sicda && ../.venv/bin/python bootstrap_agentes.py --url http://localhost:8082 --docker-env ../.env
```

### `agente_validador.py` no sube nada a 85

- Sin `ABUSEIPDB_API_KEY` está en **modo simulado**, y entonces sube todo: revisá que haya indicadores con
  `confidence < 85`.
- Con API key: el umbral por defecto es 75. Subilo con `SICDA_UMBRAL_ABUSE=90`.
- Si la consulta a AbuseIPDB falla, deja el indicador en observación y sigue (por diseño).

### `429` / `RESOURCE_EXHAUSTED` con Gemini

Cuota por minuto o diaria. El script ya frena 7 s entre consultas; si aun así:

```bash
SICDA_LOTE=5 SICDA_DELAY=15 ../.venv/bin/python ciclo_sicda_completo.py
SICDA_MODELO=gemini-2.5-flash ../.venv/bin/python ciclo_sicda_completo.py   # otro modelo
SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py                # local, sin cuota
```

Si te dice `PerDay`, la cuota del día se agotó: retomá con `SICDA_DESDE=<n>` mañana o usá Ollama.

### `No se encontraron indicadores validados en 85`

El Analista y el Respondedor filtran por `confidence = 85`. Corré el Validador primero (o el ciclo completo
en orden).

---

## Sistema y permisos

### `no space left on device`

```bash
docker system df                       # ver qué ocupa
docker system prune -a                 # imágenes sin usar y caché (NO toca volúmenes)
```

Si sólo falta espacio en el home: `du -sh ~/sicda_backup_*` y borrá respaldos viejos.

### La plataforma no se abre desde otra máquina de la red

El puerto está atado a `127.0.0.1` **a propósito**. Ver
[`05-OPERACION.md` §8](05-OPERACION.md#8-exponerla-a-la-red-local-con-precautions).

### En Windows: `bash: instalar.sh: Permission denied`

```bash
chmod +x instalar.sh
```

O con CRLF: `sed -i 's/\r$//' instalar.sh` (y `git config --global core.autocrlf input` para el futuro).

### En Windows: `wsl --install` no hace nada

Falta actualizar el Store de Windows: `wsl --update` y reiniciar. Alternativa, instalá el paquete
`Microsoft.WSL` desde la Microsoft Store.

---

## Preguntas frecuentes (no son errores)

**¿Puedo cambiar el puerto?**
Sí: `OPENCTI_PORT` en `.env` **y** `OPENCTI_URL` en `sicda/.env.sicda`. Después `docker compose up -d`.

**¿Puedo cambiar la contraseña del admin después?**
Sí, desde la UI (*Administration → Access control → Authentication*). El valor de `.env` sólo se usa en
el **primer** arranque.

**¿Cambié la `OPENCTI_ENCRYPTION_KEY` y ahora no puedo leer los datos?**
La clave cifra los secretos dentro de Elasticsearch. Si la cambiás en una instalación con datos, quedan
cifrados con la clave anterior y **no hay vuelta atrás** (salvo restaurar un backup). Dejá la clave como
estaba y cambiala sólo en instalaciones limpias.

**¿Cuánto crece el grafo?**
Depende de los feeds: del orden de cientos de MiB por semana con los 3 feeds de CTI encendidos. Con
60 GB de disco no tenés de qué preocuparte.

**¿Se puede correr sin los feeds de CTI?**
Sí, pero el grafo sólo tendrá lo que generen los agentes. Los feeds son los que lo llenan de
inteligencia real.

**¿Por qué el Respondedor no bloquea nada?**
Porque hoy es una **simulación** a propósito (ver [`04-AGENTES.md` §4](04-AGENTES.md#4-respondedor--agente_respondedorpy)).
Migrar de scripts a `sicda/respondedor.py` con llamadas reales al firewall es el siguiente paso del
proyecto.

**¿Puedo borrar `sicda_backup_v8.zip`?**
Sí: ya está desempaquetado en `sicda/` y está en `.gitignore`.
