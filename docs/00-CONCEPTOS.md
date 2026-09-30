# 00 — Conceptos: qué es SICDA y qué hace

Este documento explica **la terminología** y **el razonamiento** del proyecto, para que se pueda leer el
código y la UI sin adivinar. Si solo querés levantar la plataforma, andá directo a
[`02-INSTALACION-LINUX.md`](02-INSTALACION-LINUX.md).

---

## 1. Cyberinteligencia (CTI)

**Cyberinteligencia** es la disciplina de transformar datos sobre amenazas en decisiones. En la práctica
son tres preguntas:

1. **¿Qué pasó?** — indicar un ataque (IoC).
2. **¿Es real?** — confirmarlo con fuentes externas.
3. **¿Qué hago?** — mitigarlo y documentarlo.

SICDA automatiza exactamente esas tres preguntas, en ese orden, con un agente por paso.

## 2. IoC (Indicator of Compromise)

Un **IoC** es un dato observable que evidencia una actividad maliciosa: una IP de C2, un hash de archivo,
un dominio, una URL de phishing. En SICDA el IoC es un objeto `Indicator` de OpenCTI con:

- **Patrón STIX**: por ejemplo `[ipv4-addr:value = '198.51.100.42']`
- **Tipo**: `malicious-activity`
- **Confianza (0–100)**: cuánto nos creemos esto. Es el campo que mueve el ciclo:

| Confianza | Significado en SICDA | Quién la escribe |
|---|---|---|
| 10–50 | Sospechoso, sin verificar | Explorador (o el LLM en la ingesta masiva) |
| 85 | **Validado**:IoC malicioso confirmado | Validador (AbuseIPDB) |

El valor 85 no es arbitrario: es el umbral que usan los tres filtros del ciclo
(`confidence = 85` en Analista y Respondedor, `confidence < 85` en Validador).

## 3. STIX 2.1

**STIX** (Structured Threat Information eXpression) es el estándar de la OASIS para representar
inteligencia de amenazas. Todo lo que hay en OpenCTI es un objeto STIX:

| Objeto | Para qué lo usa SICDA |
|---|---|
| `Indicator` | El IoC (IP, hash, dominio, URL) |
| `Identity` | Las organizaciones (Ejército, Armada, Fuerza Aérea, Comando Conjunto) |
| `Report` | El informe técnico que firma el Analista |
| `Relationship` | El vínculo `related-to` entre un IoC y la organización afectada |
| `Attack Pattern` | Las técnicas MITRE ATT&CK que trae el conector de MITRE |
| `Vulnerability` | Las vulnerabilidades explotadas que trae el feed de CISA KEV |

Una relación STIX válida entre `Indicator` y `Identity` es `related-to`; ésa es la que crea el
Explorador para decir "este IoC afecta a esta organización".

## 4. Grafo de conocimiento

OpenCTI no guarda datos en tablas: guarda **nodos y relaciones** en Elasticsearch. Un `Indicator` no es un
registro suelto, es un nodo conectado a la organización, a los reportes, a los feed que lo trajeron, a las
vulnerabilidades y a las técnicas de ataque. Por eso la UI tiene pestañas `Knowledge` y `History`: el
grafo responde "¿de dónde salió esto?" y "¿quién lo cambió?".

## 5. Los cuatro agentes

Un **agente** acá es una cuenta de servicio de OpenCTI (grupo `Connectors`) con su propio token. No es un
proceso demonio: se ejecuta, hace su parte y termina. La ventaja es la **trazabilidad**: cada escritura en
el grafo queda firmada con el nombre del agente en `History`.

| Agente | Pregunta que responde | Identidad en el grafo |
|---|---|---|
| **Explorador** | ¿Qué detectamos? | `Indicator` conf. 30 + `related-to` |
| **Validador** | ¿Es cierto? | Actualiza la confianza a 85 |
| **Analista** | ¿Cómo lo documentamos? | `Report` `threat-report` |
| **Respondedor** | ¿Qué mitigamos? | Regla de bloqueo (simulada) |

Ver [`04-AGENTES.md`](04-AGENTES.md) para el detalle técnico de cada uno.

## 6. Por qué 4 agentes y no un script

1. **Reproducibilidad.** Un script monolítico escribe todo con la misma firma; acá se ve quién hizo qué.
2. **Permisos mínimos.** Cada token hace una sola cosa. En una auditoría se demuestra que el Analista
   nunca valida y el Validador nunca redacta informes.
3. **Reanudable.** Si el Validador falla, no se pierde lo que hizo el Explorador: se re-corre sólo esa fase.
4. **Escalable.** Enrutar la fase 2 a una cola con workers es natural porque ya es una unidad independiente.

## 7. Enriquecimiento: de dónde sale la inteligencia

El grafo no está vacío. Los **conectores** lo llenan solos, sin API key en su mayoría:

| Conector | Qué trae | Volumen típico |
|---|---|---|
| `connector-mitre` | Técnicas MITRE ATT&CK | ~700 attack patterns |
| `connector-cisa-known-exploited-vulnerabilities` | Vulnerabilidades explotadas confirmadas | ~250 |
| `connector-threatfox` | IoC recientes de malware (abuse.ch) | cientos por corrida |
| `connector-urlhaus` | URLs de distribución de malware | cientos por corrida |
| `connector-opencti` | Vocabularios y metadatos base de la plataforma | — |

Los conectores **internos** (`export-file-stix/csv/txt`, `import-file-stix`, `import-document`,
`import-file-yara`, `analysis`, `import-external-reference`) son los que usan la UI para importar y
exportar datos:(STIX, CSV, TXT, PDF, YARA).

## 8. IA en el ciclo

Dos usos, ambos opcionales:

- **Análisis semántico de logs** (`ciclo_sicda_completo.py`, `ingesta_masiva_ia.py`): un LLM lee un log
  desestructurado del SIEM, extrae la IP, clasifica el tipo de ataque y redacta la fundamentación. El
  resultado se inyecta como `Indicator` con confianza baja, igual que el Explorador.
  Motores: **Gemini** (`GEMINI_API_KEY`) u **Ollama local** (`SICDA_LLM=ollama`, sin internet, gratis).
- **Enriquecimiento** (`agente_validador.py`): sin `ABUSEIPDB_API_KEY` el Validador entra en **modo
  simulado** y valida todo a 85. Es lo que permite correr el ciclo completo sin ninguna cuenta externa.

## 9. Glosario rápido

| Término | Significado |
|---|---|
| **CTI** | Cyber Threat Intelligence / Cyberinteligencia |
| **IoC** | Indicador de compromiso (dato que evidencia un ataque) |
| **STIX 2.1** | Estándar OASIS para objetos de inteligencia de amenazas |
| **TAXII 2.1** | Estándar para transportar STIX por HTTP |
| **PyCTI** | Cliente oficial de Python para la API de OpenCTI |
| **Silo** | Almacenamiento de objetos compatible con S3 (aquí, `pgsty/silo`) |
| **Conector** | Servicio que trae datos de una fuente externa al grafo |
| **SIMULADO** | El código imprime lo que haría pero no lo ejecuta (p. ej. el bloqueo de firewall) |
| **Grafo de conocimiento** | Base de datos de relaciones de OpenCTI sobre Elasticsearch |
| **Feed CTI** | Fuente automática de inteligencia de amenazas |
