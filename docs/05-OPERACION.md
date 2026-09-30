# 05 — Operación diaria

Cómo manejar la plataforma una vez instalada: arrancar, parar, alimentar, respaldar, mover y actualizar.

Todos los comandos se asumen desde la raíz del proyecto salvo donde se indica.

---

## 1. Ciclo de vida del stack

```bash
docker compose ps                 # estado de los 19 contenedores
docker compose start              # arrancar los que están parados
docker compose stop               # parar (conserva los volúmenes = NO borra datos)
docker compose restart            # reiniciar
docker compose down               # borrar contenedores y red (conserva volúmenes)
docker compose down -v            # ⚠️ BORRA TAMBIÉN los volúmenes = perdés el grafo
docker compose up -d              # crear/actualizar contenedores
docker compose pull               # bajar versiones nuevas de las imágenes
```

Regla mental:

| Comando | ¿Pierdo el grafo? |
|---|---|
| `stop` / `start` / `restart` | No |
| `down` | No |
| `down -v` | **Sí** |
| `reset_sicda.sh` | **Sí** |

### Consumo

```bash
docker stats --no-stream          # RAM y CPU en vivo
docker system df                  # disco usado por imágenes, volúmenes y caché
free -h                           # RAM del host
```

Elasticsearch es el que más come: con `ELASTIC_MEMORY_SIZE=2G` anda entre 1,5 y 3 GB según indexe.
Si `opencti` se reinicia solo, casi siempre es falta de RAM.

### Logs

```bash
docker compose logs -f opencti            # la plataforma
docker compose logs --tail=100 worker     # últimos 100 del worker
docker compose logs -f connector-mitre    # un conector
docker compose logs --since=10m           # últimos 10 minutos
docker stats sicda-opencti-1              # qué servicio está rompiendo
```

---

## 2. Los conectores: cómo saber que están trabajando

UI: **Data → Ingestion → Connectors**. Cada conector muestra su **última ejecución** y la cantidad de
objetos importados. Si la última ejecución es de hace días, el conector está caído.

```bash
docker compose restart connector-mitre    # reiniciar uno
bash sicda/agregar_feeds.sh               # asegurar URLhaus + ThreatFox + CISA KEV
```

Cuándo conviene reiniciar un conector:

| Situación | Acción |
|---|---|
| Primer arranque (MITRE en 0) | `docker compose restart connector-mitre connector-opencti` |
| No carga desde ayer | `docker compose restart <conector>` |
| Después de actualizar la plataforma | `docker compose restart` de todos los conectores |
| Carga cada 24 h (KEV, URLhaus) | Es lo normal: `CONNECTOR_DURATION_PERIOD=P1D` |

### Cuánto intel carga

| Conector | Frecuencia | Objetos esperados |
|---|---|---|
| MITRE ATT&CK | Una vez, luego incremental | ~700 attack patterns, ~130 techniques |
| OpenCTI Datasets | Una vez | Vocabularios, identidades, ubicaciones estándar |
| CISA KEV | Diaria | ~250 vulnerabilidades |
| ThreatFox | Horaria | Cientos de `Indicator` por corrida |
| URLhaus | Diaria | Cientos de `Indicator` por corrida |

---

## 3. Correr el ciclo de agentes

```bash
cd sicda
../.venv/bin/python agente_explorador.py     # crea el IoC (conf. 30)
../.venv/bin/python agente_validador.py      # lo sube a 85
../.venv/bin/python agente_analista.py       # escribe el Report
../.venv/bin/python agente_respondedor.py    # regla de bloqueo (simulada)
cd ..
```

Todos son idempotentes (`update=True`): volver a correrlos **actualiza** en vez de duplicar.

Si tenés las API keys cargadas en `sicda/.env.sicda`, el ciclo masivo con IA también anda:

```bash
cd sicda
SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py    # local, sin cuota
SICDA_LLM=gemini ../.venv/bin/python ciclo_sicda_completo.py    # Google, con cuota
cd ..
```

---

## 4. Backup

```bash
bash sicda/backup_sicda.sh
```

Qué hace, en orden:

1. Detecta la carpeta del compose y el nombre del proyecto (`sicda`) leyendo etiquetas de Docker.
2. Consulta la **versión exacta** de la plataforma por GraphQL.
3. `docker compose stop` → exporta los **4 volúmenes** a `sicda_backup_<FECHA>/volumenes/*.tar.gz` con un
   `alpine` efímero → `docker compose start`.
4. Copia `docker-compose.yml` (con las imágenes **pinnadas a esa versión**), `rabbitmq.conf` y los scripts
   (sin credenciales personales).
5. Guarda el `.env` aparte, como `.env.SECRETO`.
6. Arma `sicda_backup_<FECHA>.tar` + `.sha256` en tu carpeta personal.

Resultado:

```
~/sicda_backup_2026-09-30_1815.tar                 ← datos + compose + scripts
~/sicda_backup_2026-09-30_1815.tar.sha256          ← verificación de integridad
~/sicda_backup_2026-09-30_1815.env.SECRETO         ← ⚠️ CONTRASEÑAS
```

**Cómo compartirlo** (importante):

- El `.tar` y el `.sha256` van por un canal (Drive, correo, pendrive).
- El `.env.SECRETO` va por **otro canal cifrado** (mensaje cifrado, gestor de contraseñas). Si alguien
  tiene el `.tar` pero no el `.env.SECRETO`, no puede descifrar nada; si tiene ambos, tiene todo.

Verificación del lado del receptor:

```bash
sha256sum -c sicda_backup_2026-09-30_1815.tar.sha256
```

**Qué NORespaldar**: Redis y RabbitMQ son regenerables, pero el script los incluye igual para que la
restauración sea consistente. Cosas que sí conviene respaldar aparte: tu `sicda/.env.sicda` (tokens de
los agentes) y cualquier log propio.

---

## 5. Restaurar en otra máquina

En la PC destino, con Docker instalado:

```bash
tar xf sicda_backup_2026-09-30_1815.tar
cd sicda_backup_2026-09-30_1815
bash restaurar_sicda.sh /ruta/al/sicda_backup_2026-09-30_1815.env.SECRETO
```

Qué hace: copia el `.env.SECRETO` a `.env`, asegura `COMPOSE_PROJECT_NAME`, ajusta
`vm.max_map_count`, crea los contenedores y volúmenes vacíos, **restaura cada `.tar.gz`** en su volumen
y levanta el stack. 3–5 minutos hasta que esté healthy.

Después, **obligatorio**: emitir tokens nuevos para los agentes, porque los tokens del backup pueden haber
sido revocados o duplicados:

```bash
python3 sicda/bootstrap_agentes.py --docker-env .env
```

Y verificar que el puerto publicado sea el mismo que en el `.env` restaurado (puede ser 8082).

---

## 6. Reset total

```bash
bash sicda/reset_sicda.sh .
```

Pide escribir `RESET`, hace `down -v`, `pull`, `up -d` y espera a que `opencti` esté healthy. **Borra el
grafo, los archivos, los tokens y las cuentas.** Es lo que usás si rompiste la clave de cifrado o querés
empezar de cero.

Después: `python3 sicda/bootstrap_agentes.py --docker-env .env`.

---

## 7. Actualizar la plataforma

OpenCTI versiona por fecha (`7.YYMMDD.N`). El procedimiento completo está en
[`01-ARQUITECTURA.md` §7](01-ARQUITECTURA.md#7-actualizar-de-versión). Checklist corto:

1. `bash sicda/backup_sicda.sh`
2. Cambiar **todas** las etiquetas de imagen (platform, worker, los 8 connectors) y el compose de feeds a
   la versión nueva.
3. `docker compose pull && docker compose up -d`
4. `docker compose ps` y `docker compose logs --tail=50 opencti`
5. `docker compose restart` de los conectores
6. `.venv/bin/pip install -U "pycti==<VERSION_NUEVA>"`
7. `python3 sicda/bootstrap_agentes.py --docker-env .env` (tokens nuevos si cambió el formato)
8. Correr el ciclo de los 4 agentes para verificar

**Nunca** actualices la plataforma y `pycti` a versiones distintas.

---

## 8. Exponerla a la red local (con precautions)

Por defecto **no** está expuesta: el compose publica `127.0.0.1:${OPENCTI_PORT}`. Para verla desde
otra máquina:

1. `docker-compose.yml`, línea de `ports:` → `"${OPENCTI_PORT}:8080"`.
2. `OPENCTI_EXTERNAL_SCHEME=https`, `OPENCTI_HOST=<dominio>` en `.env`.
3. Reverse proxy con TLS adelante (nginx, Caddy, Traefik) y buen certificate (Let's Encrypt).
4. Cambiá la contraseña del admin y **creá usuarios con permisos mínimos** por persona.
5. Actualizá `OPENCTI_URL` en `sicda/.env.sicda`.
6. Firewall: sólo el puerto 443 del proxy.

Si sólo necesitás que tu colleagues la vean y el riesgo es bajo, alcanza con abrir el puerto
directamente — pero enterate de que vas por HTTP en claro con un panel de inteligencia de amenazas
dentro.

---

## 9. Desinstalar

```bash
docker compose down -v                 # borra contenedores y volúmenes
docker volume ls --filter "label=com.docker.compose.project=sicda"
docker volume rm $(docker volume ls -q --filter "label=com.docker.compose.project=sicda") 2>/dev/null
rm -rf ~/sicda-opencti                 # la carpeta del proyecto
sudo rm /etc/sysctl.d/99-opencti.conf  # si corriste instalar.sh
docker image prune                     # sólo si querés liberar espacio
```

Si sólo querés el disco y no querés romper otra cosa: `docker system df` primero para ver qué hay.

---

## 10. Multiusuario y permisos

En OpenCTI: *Administration → Access control* para crear roles. La estructura de SICDA es:

| Grupo | Para qué | Permisos mínimos |
|---|---|---|
| `Connectors` | Los 4 agentes y los conectores | Lo que necesitan para crear/actualizar `Indicator`, `Report`, relaciones y leer el vocabulario |
| `Analysts` | Analystas humanos | Lectura del grafo + creación de reportes |
| `Administrators` | Sólo administración | Todo (mantenegalo con 1–2 personas) |

Crear un usuario desde la UI y asignarlo al grupo correcto. Nunca compartir el token admin.

---

## 11. Rutina recomendada

| Frecuencia | Tarea |
|---|---|
| Al empezar el día | `docker compose ps` y mirar la UI |
| Semanal | `bash sicda/backup_sicda.sh`, revisar `docker system df` |
| Mensual | Rotar `OPENCTI_ADMIN_PASSWORD` y los tokens de los agentes, revisar feeds |
| Después de cada cambio de versión | Backup → actualizar → verificar el ciclo completo |
