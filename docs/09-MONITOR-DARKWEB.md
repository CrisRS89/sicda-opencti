# 09 · Monitor dark/deep web

Recorre fuentes de la dark y deep web **tres veces por día**. Busca menciones a las entidades vigiladas
(Ejército, FF.AA., Ministerio de Defensa, dominios `.mil.ar`…) junto con términos de amenaza (filtración,
robo de datos, exfiltración, ransomware, base de datos, credenciales…). Si encuentra algo **nuevo**, manda
un informe con la evidencia a **3 números de WhatsApp**.

Si se activa, en la misma corrida también avisa de los **informes de OpenCTI con confianza ≥ 90**, con
sus IoC, sus TTP (ATT&CK) y la posible atribución a actores de amenaza.

```
 08:00 · 14:00 · 20:00
        │
        ▼
 ┌──────────────── recolectores (monitor_fuentes.py) ────────────────┐
 │ ransomware.live  víctimas publicadas en sitios de filtración (dark) │
 │ Ahmia            índice de servicios .onion                         │
 │ Telegram         canales públicos que cargues (t.me/s/<canal>)      │
 │ Buscadores .onion (opcional, por Tor)                               │
 │ Google News      lo que ya salió en prensa                          │
 └─────────────────────────────────────────────────────────────────────┘
        │  cada dato: fuente · URL · fecha de captura · SHA-256
        ▼
 coincidencias + puntaje (monitor_palabras.json) ──► ¿ya lo vi? (SQLite) ──► sí: se descarta
        │ no, y puntaje ≥ 60
        ▼
 evidencia JSON por día ──► informe ──► WhatsApp × 3 (o Telegram)
        ▲
 OpenCTI: Report con confianza ≥ 90 ──► IoC · TTP · atribución ──┘   (OPENCTI_ALERTAS=1)
```

## 1. Cómo decide qué alertar

| Regla | Puntos |
|---|---|
| Nombra una entidad **específica** (`entidad_alta`: `ejercito.mil.ar`, «Ejército Argentino», EMCO…) | +70 |
| Nombra una entidad **genérica** (`entidad`: «fuerzas armadas», «ministerio de defensa»…) | +50 |
| Cada término de amenaza distinto (`amenaza`) | +10 (máx. 30) |
| Viene de una fuente dark/deep (ransomware.live, Ahmia, .onion, Telegram) | +5 |
| ransomware.live: la víctima ya fue publicada por un grupo | +20 |
| ransomware.live: víctima de un país vigilado (`paises_vigilados`) | +30 |
| … y además de un sector sensible (`sectores_sensibles`: gobierno, defensa) | +30 |

- **Alerta** desde `MONITOR_UMBRAL` (60). Severidad: **CRÍTICA** desde 85, **ALTA** desde 70 y **MEDIA** debajo.
- **Sin entidad ni país vigilado no hay alerta**, aunque el texto diga «ransomware leak database». Si no, el
  canal se llena de ruido y la gente deja de leerlo.
- Las palabras se comparan sin mayúsculas ni tildes y **por palabra completa**: `bd` no coincide dentro de
  «abdomen».
- Lo que ya se notificó no se vuelve a mandar. Si el envío falla en los 3 números, se reintenta en la
  próxima corrida.

Para ajustar, editá [`sicda/monitor_palabras.json`](../sicda/monitor_palabras.json). Ahí también se
cargan los **canales de Telegram** y los **buscadores .onion**, que vienen vacíos a propósito: las
direcciones cambian seguido y conviene que las cargue y verifique el equipo.

## 2. Ejemplo del informe que llega

```
🛡️ SICDA · Monitor dark/deep web · TLP:AMBER
Corrida 05/11/2026 14:00 · 2 hallazgo(s) nuevo(s)

1. [CRÍTICA 100] ransomware_live
[lockbit3] ejercito.mil.ar
Coincide: ejercito.mil.ar, ejercito, AR, ransomware
Grupo: lockbit3 · País: AR · Sector: Government
Evidencia: http://lockbit….onion/post/1
SHA-256: 93877a627ce3e9cf… · capturado 2026-11-05T17:00:04+00:00

2. [ALTA 75] telegram
@canalfiltraciones: Nueva filtración: base de datos del Ministerio de Defensa…
Evidencia: https://t.me/canalfiltraciones/812
Enlace citado: https://mega.nz/xyz
…
```

Y el de OpenCTI:

```
🧠 SICDA · Informe OpenCTI · TLP:AMBER
Campaña contra mil.ar
Confianza: 95 · Publicado: 2026-11-05
IoC:
 • [ipv4-addr:value = '203.0.113.7'] (score 92)
TTP (ATT&CK):
 • T1566.002 Spearphishing Link
Posible atribución:
 • Intrusion set: APT-C-36
 • Malware: AsyncRAT
Ver en OpenCTI: http://…/dashboard/analyses/reports/<id>
```

## 3. Puesta en marcha

```bash
cd ~/sicda-opencti/sicda
../.venv/bin/pip install -r requirements.txt
cp .env.sicda.example .env.sicda      # si no lo tenías; si ya existe, agregá las variables nuevas
```

1. **Probalo sin enviar nada.** Imprime el informe en pantalla y no marca nada como visto:
   ```bash
   ../.venv/bin/python monitor_darkweb.py --ahora --seco
   ```
2. **Elegí el canal** (`NOTIF_CANAL`) y cargá los 3 números en `NOTIF_DESTINOS`. Ver §4.
3. **Una corrida real:** `../.venv/bin/python monitor_darkweb.py --ahora`
4. **Dejalo fijo** con el servicio systemd ([`sicda/monitor-darkweb.service`](../sicda/monitor-darkweb.service)),
   que usa `--daemon` y respeta `MONITOR_HORARIOS`. También sirve cron:
   ```
   0 8,14,20 * * *  cd /opt/sicda-opencti/sicda && ../.venv/bin/python monitor_darkweb.py --ahora >> monitor.log 2>&1
   ```

Pruebas offline (sin red ni credenciales): `python3 -m unittest test_monitor -v`.

## 4. Canales de envío

| Canal | Ventaja | Cuidado |
|---|---|---|
| `whatsapp_cloud` (**recomendado**) | API oficial de Meta, estable, sin intermediarios | Requiere una cuenta de WhatsApp Business y un número propio. Fuera de la ventana de 24 h Meta solo deja mandar **plantillas aprobadas**: creá una con un parámetro `{{1}}` y poné su nombre en `WA_PLANTILLA` |
| `callmebot` | Gratis, se configura en minutos | Servicio de terceros **no oficial**: el texto pasa por sus servidores. **No usarlo para información clasificada.** Cada número se registra una vez para obtener su apikey |
| `telegram` | Bot gratis, sin límites prácticos | Los destinatarios necesitan Telegram (`TELEGRAM_CHAT_IDS`) |

Si un número falla, a los otros les llega igual, y el resultado queda en la tabla `corridas`.

## 5. Conexión con OpenCTI

```
OPENCTI_ALERTAS=1
OPENCTI_UMBRAL=90
SICDA_TOKEN_MONITOR=<token de un usuario de solo lectura>
```

- Cada corrida busca los `Report` creados desde la última revisión con `confidence ≥ 90`.
- Del contenido del informe saca los **IoC** (indicadores y observables), las **TTP** (Attack Patterns con su ID
  de ATT&CK), la **posible atribución** (Intrusion Set, Threat Actor, Malware, Campaign), los CVE, el TLP y
  las referencias externas.
- **Ojo con el umbral:** el ciclo SICDA actual deja los indicadores validados en confianza **85**. Con
  umbral 90 esos informes no llegan. Hay que subir la confianza de los informes revisados por una persona
  o bajar `OPENCTI_UMBRAL`.
- Conviene crear un usuario **monitor** con rol de solo lectura en vez de reusar el token del Analista
  (ver [08-API-Y-TOKENS.md](08-API-Y-TOKENS.md)).

## 6. Trazabilidad y seguridad

- **Evidencia:** un JSON por hallazgo en `evidencias_monitor/AAAA-MM-DD/` con la URL, la fecha de captura
  (UTC), el SHA-256 del contenido, las coincidencias y el puntaje. Está fuera de git.
- **Base:** `monitor_darkweb.db` (SQLite) con las tablas `vistos`, `corridas` (qué se envió y a quién, y qué
  fuentes fallaron) y `estado`.
- **Postura pasiva:** el monitor solo lee índices y vistas públicas. **No descarga** archivos filtrados, no
  se registra en foros y no interactúa con los actores. Descargar o comprar datos filtrados exige
  autorización formal.
- **Tor:** solo para los buscadores `.onion`, con `TOR_PROXY=socks5h://127.0.0.1:9050` (`h` = el DNS también
  sale por Tor). Corré el monitor en un equipo aislado de la red operativa.
- Las consultas a Ahmia y Google revelan **qué** se busca. Si eso es sensible, mandá todo por Tor o por un
  egress dedicado.

## 7. Limitaciones conocidas

- Ahmia y ransomware.live son servicios de terceros. Si cambian su HTML o su API, ese recolector falla, el
  informe lo marca en «Fuentes con error» y las demás fuentes siguen funcionando.
- La API pública de ransomware.live devuelve solo las víctimas recientes. Por eso conviene no espaciar
  demasiado las corridas.
- Los foros cerrados y los mercados con registro no se cubren. Para eso hace falta un servicio comercial
  de inteligencia de dark web o acceso operado por personas.
