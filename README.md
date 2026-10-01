# SICDA — Sistema Integrado de Ciberdefensa Activa

> Plataforma de **cyberinteligencia (CTI)** construida sobre [OpenCTI](https://www.opencti.io/) que convierte
> alertas crudas de un SIEM en **indicadores STIX 2.1 validados**, **informes técnicos firmados** y
> **contramedidas de perímetro**, mediante un ciclo automatizado de 4 agentes.

| | |
|---|---|
| **Plataforma** | OpenCTI `7.260928.1` (imágenes pinneadas, sin `latest`) |
| **Base de conocimiento** | Grafo STIX 2.1 sobre Elasticsearch 8.19 |
| **Agentes** | 4 cuentas de servicio con token propio (Explorador, Validador, Analista, Respondedor) |
| **Interfaz web** | `http://localhost:8082` |
| **Cliente** | Python 3.10+ con `pycti==7.260928.1` |
| **Despliegue** | Docker Compose — Linux (openSUSE/Ubuntu/Fedora/Debian/Arch) y Windows (Docker Desktop + WSL2) |

---

## Índice

1. [Qué es (en 30 segundos)](#1-qué-es-en-30-segundos)
2. [Qué hace, paso a paso](#2-qué-hace-paso-a-paso)
3. [Arquitectura](#3-arquitectura)
4. [El ciclo de los 4 agentes](#4-el-ciclo-de-los-4-agentes)
5. [Requisitos](#5-requisitos)
6. [Instalación en un comando](#6-instalación-en-un-comando)
7. [Verificar que quedó bien](#7-verificar-que-quedó-bien)
8. [Estructura del repositorio](#8-estructura-del-repositorio)
9. [Documentación](#9-documentación)
10. [Operación diaria](#10-operación-diaria)
11. [Trabajo en equipo](#11-trabajo-en-equipo)
12. [Secretos y seguridad](#12-secretos-y-seguridad)
13. [Créditos y licencias](#13-créditos-y-licencias)

---

## 1. Qué es (en 30 segundos)

**OpenCTI** es una plataforma open source de cyberinteligencia: guarda la información de amenazas
(indicadores, malware, campañas, vulnerabilidades, actores) como un **grafo de conocimiento** estándar
**STIX 2.1**, y la enriquece sola con feeds públicos (MITRE ATT&CK, CISA KEV, ThreatFox, URLhaus…).

**SICDA** es la capa que se apoya sobre esa plataforma: un ciclo de **cuatro agentes**, cada uno con su
propia identidad, que recorre el mismo camino que un analista humano de un SOC:

```
Logs SIEM  →  EXPLORADOR  →  VALIDADOR  →  ANALISTA  →  RESPONDEDOR
             (crea IoC)    (enriquece)   (informe)    (bloquea)
```

Lo importante del diseño: **cada agente es una cuenta de servicio distinta dentro de OpenCTI**, con su propio
token. Por eso todo lo que hace queda **firmado y auditado** en la pestaña `History` de cada objeto del grafo.
No es un script que escribe en una base de datos: es un ciclo trazable y defendible.

Detalle conceptual: [`docs/00-CONCEPTOS.md`](docs/00-CONCEPTOS.md).

<p align="center">
  <img src="docs/img/01-cuadro-de-mando.jpg" alt="Cuadro de mando de OpenCTI" width="900">
</p>

<p align="center"><sub>Cuadro de mando de una instalación real: 15.604 indicadores de los feeds públicos y los
informes generados por el ciclo SICDA. Más capturas en <a href="docs/README.md#5-capturas-de-pantalla">docs/README.md §5</a>.</sub></p>

---

## 2. Qué hace, paso a paso

1. **Ingesta.** El Explorador lee la alerta (IP, hash, dominio, URL) y crea un objeto `Indicator` STIX 2.1
   con **confianza inicial baja (10–50)**: "esto es sospechoso, todavía no lo verifiqué".
2. **Correlación.** Enlaza ese indicador con la organización afectada mediante la relación STIX `related-to`.
3. **Validación.** El Validador consulta **AbuseIPDB** (o simula, si no hay API key) y, si la reputación supera
   el umbral, **eleva la confianza a 85**: "esto es un IoC confirmado".
4. **Reporte.** El Analista reúne los indicadores con confianza 85 y emite un objeto `Report` STIX 2.1
   (`threat-report`) con los IoC y la organización affected dentro, listo para auditoría o para exportar.
5. **Respuesta.** El Respondedor toma los IoC validados y prepara la contramedida perimetral
   (`iptables -A INPUT -s <IP> -j DROP`). **Hoy es simulación**: imprime la regla, no la aplica.
6. **Ingesta masiva con IA.** `ciclo_sicda_completo.py` procesa un log SIEM por registro con un LLM
   (Gemini o un modelo local de Ollama) para extraer la IP, clasificar el ataque y redactar la fundamentación,
   y deja el resultado inyectado en el grafo.

Lo que **no** hace: no aplica reglas de firewall reales, no se conecta solo a un SIEM real (la conexión a
QRadar/TheHive está emulada en `sicda/sicda_ecosistema_real.py`) y no expone OpenCTI a Internet.

<p align="center">
  <img src="docs/img/02-informe-sicda.jpg" alt="Informe STIX 2.1 generado por el ciclo SICDA" width="900">
</p>

<p align="center"><sub>Informe STIX 2.1 emitido por el Agente Analista: clasificación de la amenaza, el IoC
extraído del log y la fundamentación redactada por la IA local (Ollama).</sub></p>

---

## 3. Arquitectura

### 3.1 Diagrama general

```mermaid
flowchart TB
    subgraph HOST["Escritorio Linux / Windows"]
        subgraph DOCKER["Docker"]
            ES[("Elasticsearch 8.19<br/>grafo STIX 2.1")]
            RD[("Redis 8.10<br/>caché y pub/sub")]
            RMQ[["RabbitMQ 4.3<br/>cola de trabajos"]]
            S3[["Silo / MinIO<br/>archivos y artefactos"]]
            WEB{{"OpenCTI 7.260928.1<br/>API GraphQL + UI web"}}
            WRK["worker<br/>procesa la cola"]
            CONN["conectores<br/>MITRE · KEV · ThreatFox · URLhaus<br/>export/import STIX, CSV, TXT, PDF"]
            ES & RD & RMQ & S3 & WEB & WRK & CONN
        end
        PY["Agentes SICDA (Python + pycti)<br/>Explorador · Validador · Analista · Respondedor"]
        ABUSE["AbuseIPDB API<br/>reputación de IPs"]
        LLM["LLM: Gemini u Ollama local<br/>análisis semántico de logs"]
    end
    NAV["Navegador → http://localhost:8082"]
    SIEM["Logs SIEM<br/>(archivo .log)"]

    NAV --> WEB
    SIEM --> PY
    PY -->|"GraphQL + token por agente"| WEB
    WEB --> ES
    WEB --> RD
    WEB --> S3
    WRK <--> RMQ
    CONN -->|"STIX 2.1 / CSV"| WEB
    PY --> ABUSE
    PY --> LLM
```

### 3.2 Qué pieza es cada cosa

| Componente | Imagen | Función | Puertos |
|---|---|---|---|
| OpenCTI | `opencti/platform:7.260928.1` | API GraphQL, UI web, reglas de correlación, motor de reportes | `127.0.0.1:8082 → 8080` |
| worker | `opencti/worker:7.260928.1` | Consume la cola de RabbitMQ: ingesta, connectors, tareas | — |
| Elasticsearch | `elasticsearch:8.19.21` | Guarda el grafo de conocimiento (el " cerebro") | interno `9200` |
| Redis | `redis:8.10.1` | Caché, pub/sub, sesiones de trabajo | interno `6379` |
| RabbitMQ | `rabbitmq:4.3-management` | Cola de trabajos asíncronos | interno `5672`, mgmt `15672` |
| Silo (MinIO) | `pgsty/silo:latest` | Almacenamiento de archivos y artefactos (S3) | interno `9000` |
| Conectores internos | `opencti/connector-*` | Exportar/importar STIX, CSV, TXT, PDF, YARA, documentos | — |
| Conectores CTI | `connector-mitre`, `connector-opencti`, `connector-cisa-kev`, `connector-threatfox`, `connector-urlhaus` | Traen inteligencia real al grafo | — |

**16 servicios** en el compose principal + **3 conectores de feeds** en `sicda/docker-compose.feeds.yml`.

### 3.3 Conexiones y flujo de datos

- **Navegador → OpenCTI** por `http://localhost:8082`. Está publicado **solo en la loopback**
  (`127.0.0.1:${OPENCTI_PORT}`): nadie de la red local entra a la plataforma sin cambiar el compose.
  Para exponerla, cambiá la línea de `ports:` a `"${OPENCTI_PORT}:8080"` y poné HTTPS adelante.
- **Agentes → OpenCTI** por la API GraphQL (`POST /graphql`) con `Authorization: Bearer <token>`.
  Cada agente tiene **su propio token** y por lo tanto su propia firma en el grafo.
- **OpenCTI ↔ Elasticsearch** es el vínculo crítico: sin ES no hay grafo, y sin `vm.max_map_count`
  suficiente el ES no arranca.
- **Conectores → OpenCTI** empujan objetos STIX; el `worker` es quien los escribe en ES.
- **Agentes → internet** solo a dos servicios opcionales: `api.abuseipdb.com` y el LLM elegido.

Detalle completo (volúmenes, red, ciclo de vida, diagrama de secuencia): [`docs/01-ARQUITECTURA.md`](docs/01-ARQUITECTURA.md).

<p align="center">
  <img src="docs/img/03-grafo-conocimiento.jpg" alt="Grafo de conocimiento de un informe" width="900">
</p>

<p align="center"><sub>El grafo de conocimiento: un informe, sus indicadores y la organización afectada,
unidos por relaciones STIX reales.</sub></p>

### 3.4 Volúmenes de datos

| Volumen Docker | Contenido | ¿Se puede perder? |
|---|---|---|
| `sicda_esdata` | Grafo de conocimiento de Elasticsearch | **No** — es el proyecto |
| `sicda_s3data` | Archivos, documentos y reportes en el silo | **No** |
| `sicda_redisdata` | Caché de la plataforma | Sí (se regenera) |
| `sicda_amqpdata` | Cola RabbitMQ | Sí (se regenera) |

Para respaldar todo: `bash sicda/backup_sicda.sh`.

---

## 4. El ciclo de los 4 agentes

| # | Agente | Script | Qué hace | Resultado en el grafo |
|---|---|---|---|---|
| 1 | **Explorador** | `sicda/agente_explorador.py` | Crea el `Indicator` STIX desde la telemetría y lo correlaciona con la organización | `Indicator` conf. **30** + relación `related-to` |
| 2 | **Validador** | `sicda/agente_validador.py` | Consulta AbuseIPDB y decide si el IoC es real | Sube la confianza a **85** o lo deja en observación |
| 3 | **Analista** | `sicda/agente_analista.py` | Compila el informe formal | `Report` STIX 2.1 con los IoC y la organización |
| 4 | **Respondedor** | `sicda/agente_respondedor.py` | Traduce IoC validados a contramedida de perímetro | Regla de bloqueo (**simulada**) |

Detalle de cada agente, entradas/salidas y parámetros: [`docs/04-AGENTES.md`](docs/04-AGENTES.md).

<p align="center">
  <img src="docs/img/04-indicador-stix.jpg" alt="Ficha de indicador STIX" width="620">
  &nbsp;&nbsp;
  <img src="docs/img/05-lista-informes.jpg" alt="Lista de informes del ciclo" width="620">
</p>

<p align="center"><sub>Izquierda: ficha del indicador creado por el Explorador, con su historial de cambios.
Derecha: informes del ciclo, cada uno firmado por el Agente Analista.</sub></p>

---

## 5. Requisitos

**Mínimo para que funcione**

| Recurso | Mínimo | Recomendado |
|---|---|---|
| RAM libre | 8 GB | 12–16 GB (el compose oficial pide 12 GB solo en ES + Node) |
| Disco | 45 GB | 80 GB (las imágenes de Docker ocupan ~22 GB y el grafo crece) |
| CPU | 4 núcleos | 6+ núcleos |
| SO | Linux con Docker Engine 24+, o Windows 10/11 con Docker Desktop (WSL2) | — |
| Tools | Docker + Compose v2, Python 3.10–3.13, `curl` | — |

**Detalles por sistema**

- **Linux** — Elasticsearch exige `vm.max_map_count=262144`:
  ```bash
  sudo sysctl -w vm.max_map_count=262144
  echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-opencti.conf
  ```
- **Windows** — nada de `sysctl`: en Docker Desktop → *Settings → Resources → Memory* asigná **8 GB o más**
  y usá el backend **WSL2**. Corré el compose **desde la terminal de WSL2**, no desde PowerShell.
- **Sin Docker** — no hay modo alternativo: OpenCTI requiere su stack de 5 servicios.

Guía completa: [`docs/02-INSTALACION-LINUX.md`](docs/02-INSTALACION-LINUX.md) ·
[`docs/03-INSTALACION-WINDOWS.md`](docs/03-INSTALACION-WINDOWS.md)

---

## 6. Instalación en un comando

### Linux (openSUSE, Ubuntu, Debian, Fedora, Arch)

```bash
git clone https://github.com/CrisRS89/sicda-opencti.git
cd sicda-opencti
./instalar.sh
```

El script verifica prerrequisitos, ajusta `vm.max_map_count`, genera los secretos, levanta el stack,
espera a que OpenCTI esté *healthy*, crea el venv de Python, **crea los 4 agentes con sus tokens** e
importa las organizaciones SICDA. Al terminar imprime la URL y las credenciales.

Opciones: `./instalar.sh --puerto 8082 --feeds --sin-agentes --recalcular-secretos --con-ia-local`

### Windows (PowerShell, con Docker Desktop + WSL2)

```powershell
git clone https://github.com/CrisRS89/sicda-opencti.git
cd sicda-opencti
.\instalar.ps1
```

Mismo comportamiento. Opciones: `.\instalar.ps1 -Puerto 8082 -Feeds -SinAgentes`

### La IA local (para correr el ciclo sin API keys)

El ciclo SICDA puede clasificar los ataques con un **modelo local de Ollama** en vez de Gemini. Para que
no dependa de ninguna API key ni de internet en tiempo de ejecución:

```bash
./instalar.sh --con-ia-local          # instala la plataforma + Ollama + el modelo
# o, si la plataforma ya está andando:
./instalar_ia_local.sh
```

`instalar_ia_local.sh` es idempotente y **no pide sudo**: si Ollama ya está en el equipo (del sistema,
de snap, de brew o en `~/Aplicaciones`) lo reutiliza tal cual; si no está, descarga el binario oficial,
**verifica el SHA-256 contra el digest que publica GitHub**, crea un servicio de `systemd --user` y baja
`qwen2.5:3b` (1,9 GB). Los modelos quedan junto a la instalación, no en `~/.ollama`.

Después, el ciclo corre sin ninguna API key:

```bash
cd sicda
SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py
```

El script elige solo el modelo más chico que tengas descargado (medido: 3B ≈ 20 s por log, 7B ≈ 160 s
porque va a swap). Para forzar uno: `SICDA_OLLAMA_MODELO=qwen2.5:7b-instruct-q4_k_m`.

Opciones: `--modelo NOMBRE`, `--prefijo RUTA`, `--version vX.Y.Z`, `--sin-modelo`, `--reinstalar`.

### Instalación manual

Si preferís hacerlo paso a paso (o necesitás entender cada paso), está todo documentado en
[`docs/02-INSTALACION-LINUX.md`](docs/02-INSTALACION-LINUX.md) y
[`docs/03-INSTALACION-WINDOWS.md`](docs/03-INSTALACION-WINDOWS.md).

### Acceso

- **URL**: `http://localhost:8082`
- **Usuario**: `admin@sicda.local`
- **Contraseña**: la que generó `instalar.sh`/`.env` → `OPENCTI_ADMIN_PASSWORD` en el archivo `.env`
  (si no la cambiaste, el valor por defecto es `cambiame`).

---

## 7. Verificar que quedó bien

```bash
# 1. Estado de los contenedores
docker compose ps

# 2. La plataforma responde
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8082/health

# 3. Correr el ciclo completo de los 4 agentes
cd sicda
../.venv/bin/python agente_explorador.py
../.venv/bin/python agente_validador.py
../.venv/bin/python agente_analista.py
../.venv/bin/python agente_respondedor.py
```

En la UI web (http://localhost:8082) verificá:

1. **Entities → Organizations** → `Dirección de Ciberdefensa del Ejército Argentino` → pestaña
   **Knowledge**: colgan los indicadores y los reportes.
2. **Observations → Indicators** → filtrá por `Confidence = 85`.
3. **Analyses → Reports** → el `Informe Técnico de Ciberdefensa: Operación Vigilancia Terrestre`.
4. Ficha de un indicador → **History**: se ve el cambio `30 → 85` con la firma del Validador.
5. **Data → Ingestion → Connectors**: los feeds con su **última ejecución** en verde.

Lista completa de comprobaciones y qué hacer si algo falla: [`docs/07-VERIFICACION.md`](docs/07-VERIFICACION.md).

---

## 8. Estructura del repositorio

```
sicda-opencti/
├── README.md                    ← este archivo
├── CONTRIBUTING.md              ← cómo trabaja el equipo (ramas, PRs, estilo)
├── instalar.sh                  ← instalación automática en Linux
├── instalar_ia_local.sh         ← instala Ollama + el modelo para el ciclo (sin sudo)
├── instalar.ps1                 ← instalación automática en Windows
├── docker-compose.yml           ← stack principal (16 servicios)
├── .env.sample                  ← plantilla de configuración SIN secretos
├── .gitignore                   ← secretos, logs, backups y artefactos fuera del repo
├── rabbitmq.conf                ← configuración de RabbitMQ
├── .github/                     ← configuración de GitHub
│   ├── workflows/validacion.yml ← CI: sintaxis, compose y detección de secretos
│   ├── PULL_REQUEST_TEMPLATE.md ← plantilla para abrir una PR
│   └── CODEOWNERS               ← quién aprueba cada zona del repo
├── docs/                        ← documentación completa
│   ├── 00-CONCEPTOS.md
│   ├── 01-ARQUITECTURA.md
│   ├── 02-INSTALACION-LINUX.md
│   ├── 03-INSTALACION-WINDOWS.md
│   ├── 04-AGENTES.md
│   ├── 05-OPERACION.md
│   ├── 06-FAQ-TROUBLESHOOTING.md
│   ├── 07-VERIFICACION.md
│   ├── 08-API-Y-TOKENS.md
│   ├── Guía de la interfaz de OpenCTI — SICDA.pdf
│   └── Restauración del backup SICDA.pdf
└── sicda/                       ← los agentes y las herramientas del ciclo
    ├── README.md
    ├── agente_explorador.py     ← fase 1
    ├── agente_validador.py      ← fase 2
    ├── agente_analista.py       ← fase 3
    ├── agente_respondedor.py    ← fase 4
    ├── ciclo_sicda_completo.py  ← ciclo masivo con LLM
    ├── ingesta_masiva_ia.py    ← ingesta masiva regulada (anti-429)
    ├── sicda_ecosistema_real.py ← emulación QRadar + TheHive + OSINT
    ├── generar_eventos_reales.py← genera un log SIEM con IoC reales
    ├── generar_pdf_reportes.py  ← exporta los informes a PDF
    ├── diagnostico_vocabulario.py ← repara el índice de vocabulario
    ├── bootstrap_agentes.py     ← crea las 4 cuentas de servicio y sus tokens
    ├── sicda_config.py          ← credenciales fuera del código
    ├── sicda_organizaciones_stix21.json ← bundle STIX de organizaciones
    ├── docker-compose.feeds.yml ← 3 conectores de CTI real
    ├── agregar_feeds.sh         ← los levanta
    ├── backup_sicda.sh          ← respaldo completo
    ├── restaurar_sicda.sh       ← restauración en otra PC
    └── reset_sicda.sh           ← reset total (borra volúmenes)
```

---

## 9. Documentación

| Documento | Qué contiene |
|---|---|
| [`docs/00-CONCEPTOS.md`](docs/00-CONCEPTOS.md) | CTI, STIX 2.1, IoC, grafo de conocimiento, por qué 4 agentes, glosario |
| [`docs/01-ARQUITECTURA.md`](docs/01-ARQUITECTURA.md) | Diagrama completo, componentes, conexiones, volúmenes, ciclo de vida |
| [`docs/02-INSTALACION-LINUX.md`](docs/02-INSTALACION-LINUX.md) | Paso a paso por distribución, sin script y con script |
| [`docs/03-INSTALACION-WINDOWS.md`](docs/03-INSTALACION-WINDOWS.md) | Docker Desktop + WSL2, PowerShell, problemas típicos |
| [`docs/04-AGENTES.md`](docs/04-AGENTES.md) | Cada agente en detalle: qué lee, qué escribe, cómo se ejecuta |
| [`docs/05-OPERACION.md`](docs/05-OPERACION.md) | Arranque, parada, feeds, backup, restore, actualización de versión |
| [`docs/06-FAQ-TROUBLESHOOTING.md`](docs/06-FAQ-TROUBLESHOOTING.md) | Errores conocidos y su solución exacta |
| [`docs/07-VERIFICACION.md`](docs/07-VERIFICACION.md) | Checklist de verificación y qué revisar si falla |
| [`docs/08-API-Y-TOKENS.md`](docs/08-API-Y-TOKENS.md) | GraphQL, `pycti`, gestión de tokens, permisos, consultas útiles |
| [`sicda/README.md`](sicda/README.md) | Referencia de cada script y variable de entorno |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Cómo trabaja el equipo: ramas, Pull Requests, estilo de commits |
| `docs/Guía de la interfaz de OpenCTI — SICDA.pdf` | Recorrido visual por la UI |
| `docs/Restauración del backup SICDA.pdf` | Procedimiento de respaldo y restauración |

---

## 10. Operación diaria

```bash
# Estado
docker compose ps

# Logs
docker compose logs -f opencti            # plataforma
docker compose logs -f connector-mitre     # un conector

# Cycles de vida
docker compose start                      # arrancar
docker compose stop                       # parar (conserva datos)
docker compose down                       # borrar contenedores (conserva volúmenes)
docker compose restart                    # reiniciar

# Feeds de CTI real
bash sicda/agregar_feeds.sh

# Respaldo y restauración
bash sicda/backup_sicda.sh                # exporta volúmenes + .env.SECRETO
bash sicda/restaurar_sicda.sh /ruta/al/.env.SECRETO
bash sicda/reset_sicda.sh .               # BORRA todos los volúmenes (pide confirmación)
```

Detalle de cada tarea: [`docs/05-OPERACION.md`](docs/05-OPERACION.md).

---

## 11. Trabajo en equipo

El repo es **privado** y se trabaja con ramas + Pull Requests. `main` está protegido: nadie commitea
directo, todo entra con aprobación y con la CI en verde.

```bash
git clone git@github.com:CrisRS89/sicda-opencti.git
cd sicda-opencti

git config user.name  "Tu Nombre"
git config user.email "tu@correo.com"

# Un tema por rama
git checkout -b feature/mi-cambio

# ... trabajás, verificás, commiteás
git add .
git commit -m "feat: qué hace el cambio"
git push -u origin feature/mi-cambio
# GitHub te da el link para abrir la Pull Request
```

| Prefijo de rama | Para qué |
|---|---|
| `feature/` | funcionalidad nueva |
| `fix/` | corrección de algo roto |
| `docs/` | solo documentación |
| `refactor/` | reescritura sin cambiar comportamiento |
| `chore/` | mantenimiento |

La CI corre sola en cada PR y verifica: sintaxis de los scripts de shell, que los `.py` compilan, que
`docker-compose.yml` sea válido y que **no se cuele ningún secreto** en el diff.

Reglas completas, estilo de commits, cómo resolver conflictos y qué archivos requieren tu aprobación:
**[`CONTRIBUTING.md`](CONTRIBUTING.md)**.

Cada compañero genera **sus propios** tokens de OpenCTI en su máquina. Los secretos no viajan por el
repo, ni por chat, ni por Drive.

---

## 12. Secretos y seguridad

- `.env` (secretos de Docker/OpenCTI) y `sicda/.env.sicda` (tokens de los agentes y API keys) están en
  `.gitignore` y **nunca** se suben al repositorio. Después de clonar, `instalar.sh` los genera.
- Las API keys de terceros (`GEMINI_API_KEY`, `ABUSEIPDB_API_KEY`) son **opcionales**: sin ellas el
  Validador trabaja en modo simulado y el ciclo con IA usa un modelo local de Ollama.
- La UI está publicada **solo en `127.0.0.1`**. No la expongas a la red sin poner HTTPS y cambiar la
  contraseña del admin.
- `backup_sicda.sh` genera **dos archivos a propósito**: el `.tar` con los datos (compartilo por un canal)
  y el `.env.SECRETO` con las credenciales (**otro canal cifrado, nunca junto al `.tar`**).
- Después de una restauración en otra PC, **emití tokens nuevos** con
  `python sicda/bootstrap_agentes.py --docker-env .env`.

---

## 13. Créditos y licencias

- **OpenCTI** — plataforma base, Apache-2.0, © Filigran / OpenCTI-Platform. Compose derivado de
  [`OpenCTI-Platform/docker`](https://github.com/OpenCTI-Platform/docker).
- **STIX 2.1 / TAXII 2.1** — estándar de la OASIS para inteligencia de amenazas.
- **MITRE ATT&CK**, **CISA KEV**, **abuse.ch (URLhaus, ThreatFox)**, **AbuseIPDB** — fuentes de
  inteligencia que alimentan el grafo.
- Los scripts de `sicda/` son un proyecto compartido con Germán; la orquestación sobre OpenCTI es
  propia.
