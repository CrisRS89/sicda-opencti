# 07 — Verificación: cómo saber que quedó bien

Checklist para confirmar una instalación (o una actualización). Recorré las secciones en orden: si algo
falla, saltá al [FAQ](06-FAQ-TROUBLESHOOTING.md).

---

## 1. Nivel 1 — la plataforma está viva

```bash
docker compose ps
```

Los 16 contenedores del compose principal tienen que estar `Up` y los de datos, `Up (healthy)`:

```
NAME                            STATUS
sicda-opencti-1                 Up 5 minutes (healthy)
sicda-elasticsearch-1           Up 5 minutes (healthy)
sicda-redis-1                   Up 5 minutes (healthy)
sicda-rabbitmq-1                Up 5 minutes (healthy)
sicda-minio-1                   Up 5 minutes (healthy)
sicda-worker-1                  Up 5 minutes
```

Y la API responde:

```bash
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8082/          # 200
curl -s http://localhost:8082/health                                     # 401 = OK (exige clave)
```

`401` en `/health` es lo correcto: pide el `APP__HEALTH_ACCESS_KEY`. Lo que no puede ser es un error de
conexión.

## 2. Nivel 2 — la versión y la identidad

```bash
TOK=$(grep '^OPENCTI_ADMIN_TOKEN=' .env | cut -d= -f2)
curl -s -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
     -d '{"query":"{about{version}}"}' http://localhost:8082/graphql
```

Debe devolver la versión de la plataforma (`7.260928.1` en este repo) y **el token tiene que responder**:
si devuelve `Cannot query field "about"`, estás golpeando otra cosa (por ejemplo, NextCloud en el 8080).

## 3. Nivel 3 — la UI

Abrí <http://localhost:8082> y logueate con `admin@sicda.local` + `OPENCTI_ADMIN_PASSWORD` de tu `.env`.

Checklist en la UI:

| Dónde | Qué mirar | Resultado esperado |
|---|---|---|
| *Dashboard* | Carga sin errores | Gráficos con los objetos del grafo |
| *Entities → Organizations* | `Dirección de Ciberdefensa del Ejército Argentino` | Existe (la importó el bootstrap) |
| *Entities → Organizations* → esa → **Knowledge** | Indicadores y reportes | Si corriste el ciclo, aparece el IoC y el informe |
| *Observations → Indicators* | Filtro `Confidence = 85` | Al menos 1 indicador |
| *Observations → Indicators* → un indicador → **History** | Cambios | `30 → 85` con la firma del Validador |
| *Analyses → Reports* | `Informe Técnico de Ciberdefensa: ...` | Existe, con los objetos dentro |
| *Data → Ingestion → Connectors* | Última ejecución | En verde, con "objects created" > 0 |
| *Administration → Access control → Users* | `sicda-explorador`, `sicda-validador`, `sicda-analista`, `sicda-respondedor` | 4 cuentas en el grupo `Connectors` |

> Las tabs pueden estar en inglés o español según el idioma del perfil de usuario.

## 4. Nivel 4 — el ciclo de los 4 agentes

```bash
cd sicda
../.venv/bin/python agente_explorador.py
../.venv/bin/python agente_validador.py
../.venv/bin/python agente_analista.py
../.venv/bin/python agente_respondedor.py
cd ..
```

Cada uno tiene que imprimir su firma:

| Agente | Firma en la salida |
|---|---|
| Explorador | `[+] Objeto STIX 'Indicator' inyectado con éxito. ID: ...` y `Relación STIX 'related-to' establecida` |
| Validador | `[+] Validación completada: N elevados a 85, M quedan en observación.` |
| Analista | `[+] ¡ÉXITO! Objeto STIX 'Report' inyectado correctamente. ID: ...` |
| Respondedor | `[SIMULADO] iptables -A INPUT -s 198.51.100.42 -j DROP` y `FASE DE RESPUESTA ACTIVA COMPLETADA` |

Después, en la UI: el indicador tiene que estar en 85, y en *History* aparecen **dos firmas distintas**
(explorador y validador). Eso prueba que la trazabilidad funciona.

## 5. Nivel 5 — los feeds de CTI

```bash
docker compose ps | grep connector
```

Si no están los 3 de `sicda/docker-compose.feeds.yml`:

```bash
bash sicda/agregar_feeds.sh
```

En la UI, *Data → Ingestion → Connectors*: `CISA Known Exploited Vulnerabilities` debería tener
vulnerabilidades, `ThreatFox` y `URLhaus` deberían haber creado indicadores. Tarda **10–20 minutos** en
la primera pasada.

Contar objetos del grafo:

```bash
curl -s -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d '{"query":"{indicators(first:1){pageInfo{total}}}"}' http://localhost:8082/graphql
```

## 6. Nivel 6 — los datos de apoyo

| Verificación | Comando | Esperado |
|---|---|---|
| Los 4 tokens existen | `grep -c '^SICDA_TOKEN_' sicda/.env.sicda` | `4` |
| Permisos correctos | `ls -l .env sicda/.env.sicda` | Ambos `-rw-------` (600) |
| Nada secreto versionado | `git status --porcelain` | No aparecen `.env` ni `.env.sicda` |
| `pycti` con la versión correcta | `.venv/bin/pip show pycti | grep Version` | Igual a la de la plataforma |
| Scripts presentes | `test -f sicda/.env.sicda` | Ok |

## 7. Checklist de una instalación limpia

Si querés el semáforo completo de una instalación recién hecha:

- [ ] `docker compose ps` → todo `Up`, los de datos `healthy`
- [ ] `curl http://localhost:8082/` → `200`
- [ ] GraphQL `{about{version}}` responde con el token admin
- [ ] La UI abre y se puede loguear
- [ ] Existen las 8 organizaciones SICDA
- [ ] Existen las 4 cuentas de servicio en el grupo `Connectors`
- [ ] `sicda/.env.sicda` tiene 4 tokens, con permisos 600
- [ ] El ciclo de 4 agentes corre sin errores
- [ ] El indicador aparece con confianza 85 y con dos firmas en `History`
- [ ] El `Report` existe con el IoC y la organización dentro
- [ ] Los 3 feeds de CTI están levantados y con objetos importados
- [ ] `bash sicda/backup_sicda.sh` generó `.tar` + `.sha256` + `.env.SECRETO`
- [ ] `vm.max_map_count` quedó en 262144 (Linux)

Si algo de esto falla, el motivo está en el
[FAQ](06-FAQ-TROUBLESHOOTING.md).
