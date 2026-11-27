# SICDA — los scripts del ciclo

Todo lo que corre **del lado del host** (fuera de Docker) para operar el grafo de OpenCTI.
Cada script se ejecuta desde este directorio, con el venv de la raíz.

```bash
cd ~/sicda-opencti/sicda
../.venv/bin/python agente_explorador.py
```

La referencia completa (qué hace cada uno, variables y Flags) está en
[`../docs/04-AGENTES.md`](../docs/04-AGENTES.md).

---

## Monitor web / deep / dark

| Archivo | Qué hace |
|---|---|
| `monitor_darkweb.py` | Orquestador: corre en `MONITOR_HORARIOS` (06:00, 14:00 y 20:00), filtra, deduplica, pasa al agente y envía |
| `monitor_fuentes.py` | Recolectores: ransomware.live, Ahmia, .onion (Tor), Telegram, GitHub, web y pastes, HIBP, feeds RSS y Google News |
| `monitor_notificar.py` | Envío: Telegram (recomendado), WhatsApp Cloud API, CallMeBot o consola |
| `monitor_agente.py` | Agente IA: relevancia, TTP de MITRE ATT&CK (catálogo cerrado) y reporte breve; respaldo por reglas |
| `monitor_opencti.py` | Informes de OpenCTI con confianza ≥ 90, con IoC, TTP y atribución |
| `monitor_palabras.json` | Entidades vigiladas, términos de amenaza, consultas y canales |
| `monitor-darkweb.service` | Servicio systemd |
| `test_monitor.py` | Pruebas offline |

```bash
../.venv/bin/python monitor_darkweb.py --ahora --seco   # prueba: imprime, no envía
../.venv/bin/python monitor_darkweb.py --daemon         # producción
```

Sin servidor corre en GitHub Actions (`.github/workflows/monitor-darkweb.yml`). Detalle completo: [`../docs/09-MONITOR-DARKWEB.md`](../docs/09-MONITOR-DARKWEB.md).

---

## Los 4 agentes del ciclo

| Archivo | Rol | Escribe en el grafo | Token |
|---|---|---|---|
| `agente_explorador.py` | **Detecta**: crea el `Indicator` desde la telemetría y lo correlaciona con la organización | `Indicator` conf. 30 + `related-to` | `SICDA_TOKEN_EXPLORADOR` |
| `agente_validador.py` | **Valida**: consulta AbuseIPDB y sube la confianza a 85 | Actualiza `confidence` | `SICDA_TOKEN_VALIDADOR` |
| `agente_analista.py` | **Documenta**: emite el informe formal | `Report` STIX 2.1 | `SICDA_TOKEN_ANALISTA` |
| `agente_respondedor.py` | **Mitiga**: genera la regla de bloqueo (simulada) | — | `SICDA_TOKEN_RESPONDEDOR` |

```bash
../.venv/bin/python agente_explorador.py
../.venv/bin/python agente_validador.py
../.venv/bin/python agente_analista.py
../.venv/bin/python agente_respondedor.py
```

Todos usan `update=True`: son idempotentes, se pueden volver a correr sin duplicar nada.

---

## Herramientas de apoyo

| Archivo | Qué hace |
|---|---|
| `bootstrap_agentes.py` | Crea las 4 cuentas de servicio en el grupo `Connectors`, emite sus tokens en `.env.sicda` e importa el bundle de organizaciones |
| `ciclo_sicda_completo.py` | Ciclo masivo con LLM: procesa un log SIEM registro por registro (Explorador + Analista) |
| `ingesta_masiva_ia.py` | Ingesta masiva regulada (anti-429) de 15 registros con Gemini |
| `sicda_ecosistema_real.py` | Emula QRadar + TheHive + OSINT real + dictamen de IA |
| `generar_eventos_reales.py` | Genera un log SIEM de ejercicio con IoC **reales** de abuse.ch |
| `generar_pdf_reportes.py` | Exporta los informes técnicos a PDF en `reportes_oficiales_pdf/` |
| `diagnostico_vocabulario.py` | Repara el índice de vocabulario de OpenCTI (`Missing mandatory attribute for vocabulary`) |
| `sicda_config.py` | Único módulo que lee credenciales. **No editar para poner tokens** |

## Feeds de CTI y ciclo de vida

| Archivo | Qué hace |
|---|---|
| `docker-compose.feeds.yml` | 3 conectores de CTI real: CISA KEV, ThreatFox, URLhaus |
| `agregar_feeds.sh` | Genera los IDs que falten y levanta esos 3 conectores |
| `backup_sicda.sh` | Exporta los 4 volúmenes + compose + scripts → `.tar` + `.sha256` + `.env.SECRETO` |
| `restaurar_sicda.sh` | Restaura un backup en otra máquina |
| `reset_sicda.sh` | Reset total (borra volúmenes). Pide escribir `RESET` |

## Datos y configuración

| Archivo | Qué es |
|---|---|
| `sicda_organizaciones_stix21.json` | Bundle STIX 2.1 con las 8 organizaciones SICDA (importado por el bootstrap) |
| `requirements.txt` | Dependencias de Python |
| `.env.sicda.example` | Plantilla de configuración (**copiala** a `.env.sicda`) |
| `.env.sicda` | Tokens y API keys. Permisos 600, en `.gitignore`, **nunca** se sube |
| `rabbitmq.conf` | Copia de la configuración de RabbitMQ que usa el compose principal |

---

## Configuración: `.env.sicda`

```bash
cp .env.sicda.example .env.sicda
chmod 600 .env.sicda
```

| Variable | Obligatoria | Para qué |
|---|---|---|
| `OPENCTI_URL` | sí (default `http://localhost:8080`) | Debe coincidir con `OPENCTI_PORT` del `.env` raíz |
| `SICDA_TOKEN_EXPLORADOR` | sí | Los escribe `bootstrap_agentes.py` |
| `SICDA_TOKEN_VALIDADOR` | sí | idem |
| `SICDA_TOKEN_ANALISTA` | sí | idem |
| `SICDA_TOKEN_RESPONDEDOR` | sí | idem |
| `SICDA_ORG_OBJETIVO` | no | Organización a la que se vinculan los IoC |
| `GEMINI_API_KEY` | no | Sin ella: los scripts con IA abortan; el Validador sigue funcionando |
| `ABUSEIPDB_API_KEY` | no | Sin ella: el Validador valida en **modo simulado** (todo a 85) |

`sicda_config.py` lee este archivo y lo pisa con las variables del entorno, así que
`OPENCTI_URL=http://localhost:8082 ../.venv/bin/python agente_analista.py` también funciona.

---

## Ciclo masivo con IA

```bash
# Generar el log de entrada con IoC reales de abuse.ch
../.venv/bin/python generar_eventos_reales.py --total 50

# Procesarlo con el LLM (local y gratis)
SICDA_LOG=siem_real_50.log SICDA_LLM=ollama ../.venv/bin/python ciclo_sicda_completo.py

# O con Gemini (tiene cuota)
SICDA_LOG=siem_real_50.log SICDA_LLM=gemini ../.venv/bin/python ciclo_sicda_completo.py
```

Variables: `SICDA_LOG`, `SICDA_LOTE`, `SICDA_DESDE`, `SICDA_LLM`, `SICDA_MODELO`, `SICDA_DELAY`,
`SICDA_OLLAMA_MODELO`, `OLLAMA_URL`. Tabla completa en
[`../docs/08-API-Y-TOKENS.md` §7](../docs/08-API-Y-TOKENS.md#7-variables-de-entorno-de-los-scripts).
