# 04 — Los agentes y el resto de las herramientas

Todos los scripts viven en `sicda/`, se ejecutan **desde ese directorio** (porque `sicda_config.py` busca
`.env.sicda` ahí) y usan el venv de la raíz.

```bash
cd sicda
../.venv/bin/python <script>.py
```

---

## 0. Configuración común: `sicda_config.py`

Es el **único** módulo que toca credenciales. Ningún script tiene secretos en el código.

| Qué expone | De dónde sale |
|---|---|
| `OPENCTI_URL` | `OPENCTI_URL` en `sicda/.env.sicda` (default `http://localhost:8080`) |
| `ORG_OBJETIVO` | `SICDA_ORG_OBJETIVO` (default: *Dirección de Ciberdefensa del Ejército Argentino*) |
| `token("explorador"\|"validador"\|"analista"\|"respondedor")` | `SICDA_TOKEN_*` — **falla con `SystemExit`** si falta |
| `gemini_key()` | `GEMINI_API_KEY` |
| `abuseipdb_key()` | `ABUSEIPDB_API_KEY` |

Prioridad: variable de entorno > `.env.sicda`. Carga con `os.environ.setdefault`, así que una variable
exportada en la shell pisa el archivo.

```bash
cp sicda/.env.sicda.example sicda/.env.sicda    # lo completa bootstrap_agentes.py
chmod 600 sicda/.env.sicda
```

---

## 1. Explorador — `agente_explorador.py`

**Fase de detección.** Convierte una alerta de telemetría en un objeto del grafo.

| | |
|---|---|
| **Entra** | Datos del evento de la línea 20–21: `ip_maliciosa`, `nombre_campana` (en el script actual: `198.51.100.42`, *Operación Vigilancia Terrestre*) |
| **Escribe** | `Indicator` STIX: `pattern_type=stix`, `pattern=[ipv4-addr:value = '<IP>']`, `indicator_types=[malicious-activity]`, `confidence=30` |
| **Escribe** | `Relationship` `related-to` entre el indicador y `SICDA_ORG_OBJETIVO` |
| **Token** | `SICDA_TOKEN_EXPLORADOR` |
| **Idempotencia** | `update=True`: si corrés dos veces, actualiza en vez de duplicar |

```bash
../.venv/bin/python agente_explorador.py
```

Salida típica:

```
[+] Agente Explorador IA: Autenticado correctamente en el repositorio central.
[!] Alerta de telemetría: Detectada infraestructura C2 potencial en la IP: 198.51.100.42
[+] Objeto STIX 'Indicator' inyectado con éxito. ID: 8a1f...
[+] Relación STIX 'related-to' establecida con éxito con la entidad 'Dirección de Ciberdefensa...'
```

> Para que explore un IoC real en vez del del ejercicio, editá `ip_maliciosa` y `nombre_campana`
> (líneas 20–21) o usá el ciclo masivo (sección 6).

---

## 2. Validador — `agente_validador.py`

**Fase de enriquecimiento y confirmación.** Decide si lo detectado es un IoC real.

| | |
|---|---|
| **Busca** | Todos los `Indicator` con `confidence < 85` |
| **Extrae** | La IP del patrón STIX con una expresión regular |
| **Consulta** | `https://api.abuseipdb.com/api/v2/check` (score de abuso de los últimos 90 días) |
| **Decide** | `score >= SICDA_UMBRAL_ABUSE` (default 75) → eleva a **85** |
| **Si no hay `ABUSEIPDB_API_KEY`** | Modo **SIMULADO**: valida todo a 85, con evidencia `"validación simulada"` |
| **Si la API falla** | Deja el indicador en observación y sigue (no lo descarta) |

```bash
../.venv/bin/python agente_validador.py
SICDA_UMBRAL_ABUSE=90 ../.venv/bin/python agente_validador.py    # umbral más estricto
```

Salida típica:

```
[+] Fase de Validación - SICDA
[+] Autenticado. Modo de validación: REAL (AbuseIPDB)
[+] Indicadores con confianza < 85: 12
    [✔] 198.51.100.42 -> 85 | AbuseIPDB 96% (34 reportes, 90 días)
[+] Validación completada: 11 elevados a 85, 1 quedan en observación.
```

Rate limit: entre consultas espera 1 s. Con 50 indicadores son ~50 s.

---

## 3. Analista — `agente_analista.py`

**Fase de documentación.** Empaqueta lo validado en un informe formal.

| | |
|---|---|
| **Busca** | `Indicator` con `confidence = 85`; toma el primero |
| **Escribe** | `Report` STIX 2.1: `name="Informe Técnico de Ciberdefensa: Operación Vigilancia Terrestre"`, `report_types=[threat-report]`, `confidence=85`, `objects=[indicador, organización]` |
| **Relaciona** | La organización objetivo sale de `SICDA_ORG_OBJETIVO` |
| **Si no hay indicadores validados** | Imprime `[-] No se encontraron...` y sale con código 0 |

```bash
../.venv/bin/python agente_analista.py
```

En la UI: *Analyses → Reports* → el informe. En *Knowledge* de la organización aparecen el IoC y el
reporte.

---

## 4. Respondedor — `agente_respondedor.py`

**Fase de mitigación.** Traduce IoC validados a contramedidas de perímetro.

| | |
|---|---|
| **Busca** | `Indicator` con `confidence >= 85` (`getAll=True`) |
| **Extrae** | El valor del patrón STIX (la IP, o el hash) |
| **Produce** | Una regla de bloqueo por IoC |
| **Estado** | **SIMULADO**: imprime la regla, no la aplica |
| **Ojo** | Usa `getAll=True`: con los feeds de CTI encendidos hay cientos de IoC validados y puede tardar 2–5 minutos |

```
[!] Procesando Alerta Crítica: 'IP del Servidor C2 - Operación Vigilancia Terrestre'
    [+] Patrón STIX extraído: [ipv4-addr:value = '198.51.100.42']
    [*] Conectando de forma segura con el Firewall Perimetral de la Red de Confianza...
    [CONTRAMEDIDA] Aplicando regla estricta de DROP en el cortafuegos táctico.
    [SIMULADO] iptables -A INPUT -s 198.51.100.42 -j DROP
    [!] Regla NO aplicada: el Respondedor todavía es simulado.
```

> Conocido: para indicadores de **hash** el mensaje muestra `SHA-256` en vez del hash, porque el
> patrón es `[file:hashes.'SHA-256' = '...']` y la extracción toma el primer valor entre comillas.
> No afecta el flujo; el valor correcto está en `pattern` del indicador.

**Para hacerlo real** (futuro): reemplazar los `print` por llamadas a la API del firewall (pfSense,
FortiGate, iptables vía SSH) y verificar la respuesta antes de dar la mitigación por buena.

---

## 5. `bootstrap_agentes.py` — el que crea las identidades

Se corre **una vez por instalación** (o después de un reset/restauración).

```bash
cd sicda
../.venv/bin/python bootstrap_agentes.py \
    --url http://localhost:8082 \
    --docker-env ../.env \
    --bundle sicda_organizaciones_stix21.json
```

| Flag | Para qué |
|---|---|
| `--url` | URL de OpenCTI (default `http://localhost:8080`, o `$OPENCTI_URL`) |
| `--docker-env` | Archivo `.env` del que saca `OPENCTI_ADMIN_TOKEN` |
| `--bundle` | Bundle STIX de organizaciones a importar por API |
| `--grupo` | Grupo de OpenCTI donde crear las cuentas (default `Connectors`) |

Qué hace, exactamente:

1. Se autentica con el **token admin** (no con usuario y contraseña).
2. Importa `sicda_organizaciones_stix21.json` (8 organizaciones de las tres FFAA y el Comando Conjunto).
3. Por cada uno de los 4 agentes: busca si ya existe el usuario, lo crea si falta, lo mete en el grupo,
   **emite un token de API** y lo escribe en `sicda/.env.sicda` (permisos 600).
4. **No** reimprime los tokens: quedan sólo en `.env.sicda`.

---

## 6. `ciclo_sicda_completo.py` — el ciclo con IA, en lote

Procesa un **log SIEM** registro por registro. Por cada línea: manda el log al LLM, crea el `Indicator`
con la confianza que sugiera el modelo, lo enlaza a la organización y emite el `Report` formal.

| Variable | Default | Para qué |
|---|---|---|
| `SICDA_LOG` | `siem_bulk_alerts.log` | Archivo de entrada |
| `SICDA_LOTE` | `15` | Cuántos registros procesa en esta corrida |
| `SICDA_DESDE` | `1` | Desde qué registro (1-based), para retomar |
| `SICDA_LLM` | `gemini` | `gemini` u `ollama` |
| `SICDA_MODELO` | `gemini-2.5-flash-lite` | Modelo de Google |
| `SICDA_OLLAMA_MODELO` | el más chico instalado | Modelo local. Si no lo definís, el script lo detecta solo consultando `/api/tags` de Ollama y elige **el más chico** (es el que demora menos con poca RAM) |
| `OLLAMA_URL` | `http://localhost:11434` | Endpoint de Ollama |
| `SICDA_DELAY` | `7` con Gemini, `0` con Ollama | Pausa entre consultas (cuota) |

```bash
# Con Gemini
SICDA_LLM=gemini SICDA_LOTE=15 ../.venv/bin/python ciclo_sicda_completo.py

# Con modelo local (sin internet, sin cuota)
SICDA_LLM=ollama SICDA_OLLAMA_MODELO=qwen2.5:3b ../.venv/bin/python ciclo_sicda_completo.py

# Retomar después de agotar la cuota diaria
SICDA_DESDE=16 SICDA_LOTE=15 ../.venv/bin/python ciclo_sicda_completo.py
```

**Formato esperado de cada línea del log** (el LLM lo entiende por contexto, pero ayuda que lo tenga):

```
2026-09-28 14:02:11 FW-ALERT src=203.0.113.77 dst=10.20.1.5 proto=tcp dpt=22 action=block msg="SSH brute force" Organización: Dirección de Ciberdefensa de la Armada Argentina. Fuente: QRadar
```

El LLM devuelve un JSON validado por esquema Pydantic (`AnalisisCognitivoSIEM`): `ip_maliciosa`,
`tipo_ataque`, `confianza_sugerida` (10–50), `fundamentacion_ia`.

> **Rendimiento con IA local** (medido el 30/09/2026 en esta máquina, 3 casos completos):
>
> | Modelo | RAM que deja libre | Tiempo por log |
> |---|---|---|
> | `qwen2.5:3b` | ~6,5 GB | **16–23 s** ✅ |
> | `qwen2.5:7b-instruct-q4_k_m` | ~2,9 GB (va a swap) | **160 s** ⚠️ |
>
> El script elige solo el modelo más chico que tengas descargado, así que con el 3B instalado el ciclo
> de 15 casos baja de ~40 minutos a **~5 minutos**. El 3B clasifica bien los ataques; el 7B redacta
> fundamentaciones más largas y barrocas, useful si hay que justificarse ante un oficial.

**Si no tenés `siem_bulk_alerts.log`**, generá uno con IoC reales de fuentes públicas:

```bash
../.venv/bin/python generar_eventos_reales.py --total 50
# → siem_real_50.log + siem_real_50_fuentes.json (trae la URL de origen de cada IoC)
SICDA_LOG=siem_real_50.log ../.venv/bin/python ciclo_sicda_completo.py
```

---

## 7. `ingesta_masiva_ia.py` — ingesta masiva regulada

Versión anterior y más simple: lee las primeras 15 líneas de `siem_bulk_alerts.log`, las analiza con
Gemini (`gemini-2.5-flash`, pausa de 4 s) e inyecta los `Indicator` de una sola ráfaga. **No** crea
reportes ni relaciones.

```bash
../.venv/bin/python ingesta_masiva_ia.py
```

Se usa para medir la tasa de ingesta sostenida. Si ves `RESOURCE_EXHAUSTED / PerDay`, cambiá
`SICDA_MODELO` o esperá el_reset de cuota.

---

## 8. `sicda_ecosistema_real.py` — QRadar + TheHive + OSINT

Emula el entorno operativo real: trae una **ofensiva de QRadar** embebida en el código, la corrobora
contra **AbuseIPDB real**, y fusiona todo en un dictamen del LLM (`DictamenSeguridad` con
clasificación MITRE, score y análisis fusionado).

```bash
../.venv/bin/python sicda_ecosistema_real.py
```

Requiere **las dos** API keys (`GEMINI_API_KEY` y `ABUSEIPDB_API_KEY`). Sirve para demostrar el
concepto de "SIEM → OSINT → IA" en una presentación sin montar un QRadar.

---

## 9. `generar_pdf_reportes.py` — informes en PDF

Busca los `Report` que empiezan con *"Informe Técnico SICDA"* y los exporta a PDF con `fpdf2` en
`sicda/reportes_oficiales_pdf/`.

```bash
../.venv/bin/python generar_pdf_reportes.py
```

---

## 10. `diagnostico_vocabulario.py` — reparación del índice

OpenCTI guarda en Elasticsearch una lista de valores válidos por campo (`pattern_type`, `indicator_types`,
etc.). Si el índice se daña (apagado abrupto, OOM), falla todo `create` con:

```
Missing mandatory attribute for vocabulary
```

El script compara lo que ve el admin contra lo que ve el agente, y **recrea** los valores estándar que
faltan (`stix`, `pcre`, `sigma`, `snort`, `suricata`, `yara`, `spl`, `eql`, `shodan`, `tanium-signal`,
`sentinel-rule`).

```bash
../.venv/bin/python diagnostico_vocabulario.py
```

Saca el token admin del propio contenedor (`docker exec sicda-opencti-1 printenv APP__ADMIN__TOKEN`), así
que **funciona aunque no tengas el token a mano**.

---

## 11. Scripts de shell

| Script | Qué hace |
|---|---|
| `agregar_feeds.sh` | Genera los IDs que falten en `.env` y levanta `docker-compose.feeds.yml` junto al compose principal |
| `backup_sicda.sh` | Detiene el stack, exporta los 4 volúmenes a `.tar.gz`, arma un `.tar` + `.sha256` + `.env.SECRETO` |
| `restaurar_sicda.sh` | Crea contenedores y volúmenes vacíos, restaura los `.tar.gz` y levanta el stack |
| `reset_sicda.sh` | `down -v` + `pull` + `up`: borra **todo** (pide escribir `RESET`) |

`agregar_feeds.sh` detecta el directorio del compose leyendo la etiqueta
`com.docker.compose.project.working_dir` del contenedor `sicda-opencti-1`, así que funciona desde
cualquier carpeta.

Detalle de cada uno: [`05-OPERACION.md`](05-OPERACION.md).

---

## 12. Requisitos de Python

`sicda/requirements.txt`:

```
pycti==7.260928.1     # cliente oficial de la API de OpenCTI
google-genai          # SDK de Gemini (ciclo con IA)
pydantic              # validación por esquema de la salida del LLM
requests              # consultas HTTP (AbuseIPDB, fuentes abuse.ch)
fpdf2                 # exportador de informes a PDF
```

```bash
cd ~/sicda-opencti && .venv/bin/pip install -r sicda/requirements.txt
```

`pycti` **tiene que coincidir exactamente** con la versión de la plataforma: la API GraphQL cambia entre
builds.
