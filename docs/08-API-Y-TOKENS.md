# 08 — API GraphQL, tokens y pycti

Cómo se comunican los agentes con OpenCTI, cómo se manejan los tokens y qué consultas handy existen para
automatizar o verificar.

---

## 1. El canal: una sola API

OpenCTI expone **una API GraphQL** en `POST /graphql`. Todo (UI, conectores, agentes) habla por ahí.

```bash
curl -s -X POST http://localhost:8082/graphql \
  -H "Authorization: Bearer $OPENCTI_ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ about { version } }"}'
```

Respuesta:

```json
{"data":{"about":{"version":"7.260928.1"}}}
```

Sin `Authorization` responde `{"errors":[{"message":"Access denied"}]}`.

---

## 2. Los tokens

| Token | Dónde vive | Para qué |
|---|---|---|
| Admin de la plataforma | `OPENCTI_ADMIN_TOKEN` en `.env` | Bootstrap, diagnóstico, operaciones manuales |
| De los agentes | `SICDA_TOKEN_*` en `sicda/.env.sicda` | Cada agente, sólo su parte |
| El usuario logueado | Sesión de la UI (JWT) | Navegación web |

**Cada token es una identidad.** Es lo que hace trazable al ciclo: el `History` de un indicador muestra
"creado por `sicda-explorador`" y "actualizado a 85 por `sicda-validador`".

### Emitir tokens

```bash
cd sicda
../.venv/bin/python bootstrap_agentes.py --url http://localhost:8082 --docker-env ../.env
```

El script es idempotente: si el usuario ya existe, no lo duplica; emite un token nuevo y lo escribe en
`sicda/.env.sicda`.

### Emitir uno a mano (UI)

*Administration → Access control → Users → [usuario] → Manage tokens → Add token*.

### Rotar tokens

1. Emití un token nuevo.
2. Actualizá `sicda/.env.sicda`.
3. **Revocá el viejo** desde la UI o por API.
4. Si algo falla, `bootstrap_agentes.py` vuelve a emitir.

Nunca commitees tokens. `sicda/.env.sicda` está en `.gitignore` y debe quedar con permisos `600`.

---

## 3. `pycti`, el cliente de Python

`pycti` es el SDK oficial. Versión exacta: `7.260928.1` (una por build de la plataforma).

```python
from pycti import OpenCTIApiClient

client = OpenCTIApiClient("http://localhost:8082", token)
indicadores = client.indicator.list(filters={"mode": "and", "filters": [], "filterGroups": []})
```

### Los filtros, que son lo más importante

Todos los `list`/`read` de `pycti` aceptan el mismo formato:

```python
filtros = {
    "mode": "and",                                  # "and" | "or"
    "filters": [
        {"key": "confidence", "values": ["85"], "operator": "gte"},
        {"key": "category", "values": ["pattern_type_ov"]},
    ],
    "filterGroups": [],
}
```

Operadores: `eq` (default), `gt`, `lt`, `gte`, `lte`, `not_eq`, `contains`, `starts_with`, `ends_with`.

### Methods que usa SICDA

| Method | Qué hace |
|---|---|
| `client.indicator.create(...)` | Crea un `Indicator` (o actualiza, con `update=True`) |
| `client.indicator.update_field(id, input={"key": "confidence", "value": ["85"]})` | Actualiza **un** campo sin pisar el resto |
| `client.indicator.list(filters=..., getAll=True)` | Lista; `getAll=True` trae todo (no paginado) |
| `client.identity.read(filters=...)` | Busca la organización |
| `client.report.create(...)` | Crea el `Report` STIX con `objects=[ids]` |
| `client.stix_core_relationship.create(...)` | Crea la relación (`related-to`) |
| `client.vocabulary.list/create(...)` | Vocabulario (lo usa el diagnóstico) |

`update=True` en los `create` es lo que hace que los scripts sean **idempotentes**: se pueden correr
cuántas veces sin duplicar objetos.

---

## 4. Consultas útiles

### Total de objetos por tipo

```bash
q() { curl -s -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
      -d "{\"query\":\"$1\"}" http://localhost:8082/graphql; }

q '{indicators(first:1){pageInfo{globalCount}}}'
q '{reports(first:1){pageInfo{globalCount}}}'
q '{identities(first:1){pageInfo{globalCount}}}'
q '{attackPatterns(first:1){pageInfo{globalCount}}}'
q '{vulnerabilities(first:1){pageInfo{globalCount}}}'
```

> En 7.x el tipo del token es `ApiToken` (no `Token`), `user.read()` sin `include_tokens=True` devuelve
> `api_tokens` vacío, y `Query.connectors` no acepta `first`.

### Trampas de esta versión (7.260928.1) — comprobadas

Estas consultas **fallan** aunque parezcan correctas. Si te tiran
`GRAPHQL_VALIDATION_FAILED`, el mensaje te dice el valor válido:

| Querés | ❌ No funciona | ✅ Funciona |
|---|---|---|
| Total de objetos | `pageInfo{total}` | `pageInfo{globalCount}` |
| Ordenar | `orderBy: created_at_DESC` | `orderBy: created_at` (en 7.260928.1 **no** existe el sufijo `_DESC`) |
| Campos de fecha | `createdAt` | `created_at` |
| Objetos de un informe | `report{objectsCount}` | `report{objects{edges{node{...}}}}` (y el `node` es una unión: exige `... on StixCoreObject` / `BasicObject`) |

Ejemplo verificado:

```bash
q '{indicator(id:"<ID>"){pattern confidence created_at}}'
q '{report(id:"<ID>"){name created_at}}'
```

### Los indicadores con confianza 85

```bash
q '{indicators(first:10, filters:{mode:"and",filters:[{key:"confidence",values:["85"]}],filterGroups:[]}){edges{node{name confidence pattern}}}}'
```

### Historial de un indicador

```bash
q '{indicator(id:"<ID>"){name confidence history(first:10){edges{node{event_type creator{user{login}}}}}}}'
```

### Los reportes SICDA

```bash
q '{reports(first:10, filters:{mode:"and",filters:[{key:"name",values:["Informe Técnico SICDA"],operator:"starts_with"}],filterGroups:[]}){edges{node{name published confidence objects{edges{node{... on Indicator {name}}}}}}}}'
```

### Los conectores y su estado

```bash
q '{connectors{edges{node{name connector_category state}}}}'
```

---

## 5. Autenticarse sin `pycti`

Si necesitás un script chico y no querés instalar nada:

```bash
TOK=$(grep '^OPENCTI_ADMIN_TOKEN=' .env | cut -d= -f2)
curl -s -X POST http://localhost:8082/graphql \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d '{"query":"{ indicators(first:5){ edges { node { name confidence } } } }"}' | python3 -m json.tool
```

En PowerShell:

```powershell
$tok = (Select-String -Path .env -Pattern '^OPENCTI_ADMIN_TOKEN=').Line.Split('=')[1]
curl.exe -s -X POST http://localhost:8082/graphql `
  -H "Authorization: Bearer $tok" -H "Content-Type: application/json" `
  -d '{"query":"{ indicators(first:5){ edges { node { name confidence } } } }"}'
```

---

## 6. Escribir tu propio agente

```python
# sicda/mi_agente.py
from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token
from pycti import OpenCTIApiClient

client = OpenCTIApiClient(OPENCTI_URL, token("explorador"))   # reusá un token existente
```

Reglas para que tu agente sea un buen ciudadano del grafo:

1. **Nunca** uses el token admin. Creá una cuenta de servicio para tu agente.
2. Usá `update=True` en los `create`: así el script es idempotente.
3. Actualizá campos con `update_field`, no con un `create` completo (perdés campos ajenos).
4. Poné en `description` **de dónde** salió el dato: el grafo de CTI se audita por procedencia.
5. Elegí la confianza con criterio: baja para "lo detecté", alta sólo para "lo confirmé".
6. Escribí desde `sicda/` y usá el venv: `../.venv/bin/python mi_agente.py`.

---

## 7. Variables de entorno de los scripts

| Variable | Scripts | Default | Efecto |
|---|---|---|---|
| `OPENCTI_URL` | todos | `http://localhost:8080` | URL de la plataforma |
| `SICDA_ORG_OBJETIVO` | todos | *Dirección de Ciberdefensa del Ejército Argentino* | Organización a la que se vinculan los IoC |
| `SICDA_TOKEN_*` | todos | — | Token por agente (obligatorio) |
| `GEMINI_API_KEY` | ciclo, ingesta, ecosistema, pdf | — | Sin ella: `gemini_key()` aborta |
| `ABUSEIPDB_API_KEY` | validador, ecosistema | — | Sin ella: Validador en modo simulado |
| `SICDA_UMBRAL_ABUSE` | validador | `75` | % mínimo de AbuseIPDB para validar |
| `SICDA_LLM` | ciclo | `gemini` | `gemini` o `ollama` |
| `SICDA_MODELO` | ciclo | `gemini-2.5-flash-lite` | Modelo de Google |
| `SICDA_OLLAMA_MODELO` | ciclo | el más chico instalado | Modelo local de Ollama; si no se define, se autodetecta vía `/api/tags` y elige el de menor cantidad de parámetros |
| `OLLAMA_URL` | ciclo | `http://localhost:11434` | Endpoint de Ollama |
| `SICDA_LOG` | ciclo | `siem_bulk_alerts.log` | Log de entrada |
| `SICDA_LOTE` | ciclo | `15` | Registros por corrida |
| `SICDA_DESDE` | ciclo | `1` | Registro inicial (1-based), para retomar |
| `SICDA_DELAY` | ciclo | `7` (Gemini) / `0` (Ollama) | Pausa entre consultas |

---

## 8. Mapa rápido de la API GraphQL de OpenCTI 7.x

Tipos de consulta que se usan en este proyecto:

| Query | Devuelve |
|---|---|
| `about` | Versión y build de la plataforma |
| `indicators` | `Indicator` (IoC) |
| `reports` | `Report` |
| `identities` | `Identity` (organizaciones, actores) |
| `attackPatterns` | Técnicas MITRE |
| `vulnerabilities` | Vulnerabilidades (CISA KEV) |
| `stixCoreRelationships` | Relaciones `related-to` |
| `connectors` | Conectores y su estado |
| `vocabularies` / `vocabulary` | Vocabularios (usado por el diagnóstico) |

Para el modelo completo, la referencia oficial está en
<https://docs.opencti.io/latest/developer/api/graphql/> y el introspection en
<http://localhost:8082/graphql> (pestaña *Documentation*).
