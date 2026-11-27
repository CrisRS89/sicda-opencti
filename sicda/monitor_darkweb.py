"""Monitor web / deep / dark de SICDA.

Tres veces por día (HORARIOS: 06:00, 14:00 y 20:00) recorre las fuentes de monitor_fuentes.py y busca
las palabras clave de monitor_palabras.json. Los hallazgos NUEVOS que nombran a una entidad vigilada
pasan por el agente (monitor_agente.py), que descarta el ruido, infiere las TTP de MITRE ATT&CK y
escribe un reporte breve. Cada hallazgo relevante llega por Telegram con su link y su hash de evidencia.

Si OPENCTI_ALERTAS=1, en la misma corrida también avisa de los informes de OpenCTI con confianza
>= OPENCTI_UMBRAL (90), con sus IoC, TTP y posible atribución.

Uso:
  python3 monitor_darkweb.py --ahora          una corrida ahora (sirve para cron)
  python3 monitor_darkweb.py --daemon         queda corriendo y se dispara en HORARIOS
  python3 monitor_darkweb.py --ahora --seco   no envía ni marca como visto: imprime el informe
  python3 monitor_darkweb.py --ahora --fuentes ransomware_live,ahmia

Trazabilidad: cada hallazgo guarda fuente, URL, fecha de captura y SHA-256 del contenido en la base
SQLite y en un JSON de evidencia por día. Lo ya visto no se vuelve a alertar.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import traceback
import unicodedata
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import sicda_config  # noqa: F401  — carga .env.sicda en el entorno
import monitor_agente as agente
import monitor_fuentes as fuentes
import monitor_notificar as notificar
import monitor_opencti as octi

AQUI = Path(__file__).resolve().parent
PALABRAS = Path(os.environ.get("MONITOR_PALABRAS", AQUI / "monitor_palabras.json"))
BASE = Path(os.environ.get("MONITOR_DB", AQUI / "monitor_darkweb.db"))
EVIDENCIAS = Path(os.environ.get("MONITOR_EVIDENCIAS", AQUI / "evidencias_monitor"))
ZONA = ZoneInfo(os.environ.get("MONITOR_ZONA", "America/Argentina/Buenos_Aires"))
HORARIOS = [h.strip() for h in os.environ.get("MONITOR_HORARIOS", "06:00,14:00,20:00").split(",") if h.strip()]
UMBRAL = int(os.environ.get("MONITOR_UMBRAL", "60"))
MAX_EN_MENSAJE = int(os.environ.get("MONITOR_MAX_HALLAZGOS", "15"))
IA_MAX = int(os.environ.get("IA_MAX_POR_CORRIDA", "25"))
TLP = os.environ.get("MONITOR_TLP", "TLP:AMBER")


# ======================================================================= coincidencias y puntaje
def normalizar(s: str) -> str:
    s = unicodedata.normalize("NFKD", (s or "").lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def _patron(termino: str) -> re.Pattern:
    return re.compile(r"(?<![\w.])" + re.escape(normalizar(termino)) + r"(?!\w)")


class Reglas:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.grupos = {g: [(t, _patron(t)) for t in cfg.get(g, [])]
                       for g in ("entidad_alta", "entidad", "amenaza")}
        self.paises = {normalizar(p) for p in cfg.get("paises_vigilados", [])}
        self.sectores = [normalizar(s) for s in cfg.get("sectores_sensibles", [])]

    def evaluar(self, h: fuentes.Hallazgo) -> tuple[int, dict]:
        texto = normalizar(f"{h.titulo} {h.texto} {h.url}")
        enc = {g: sorted({t for t, p in pats if p.search(texto)}) for g, pats in self.grupos.items()}
        puntaje = 0
        if enc["entidad_alta"]:
            puntaje += 70
        elif enc["entidad"]:
            puntaje += 50
        puntaje += min(30, 10 * len(enc["amenaza"]))
        if h.fuente in fuentes.FUENTES_DARK:
            puntaje += 5
        # ransomware.live: la víctima ya está publicada por un grupo de ransomware
        if h.fuente == "ransomware_live":
            puntaje += 20
            if "ransomware" not in enc["amenaza"]:
                enc["amenaza"].append("ransomware")
            pais = normalizar(h.extra.get("pais", ""))
            sector = normalizar(h.extra.get("sector", ""))
            if pais in self.paises:
                puntaje += 30
                enc["pais"] = [h.extra.get("pais")]
                if any(s in sector for s in self.sectores):
                    puntaje += 30
                    enc["sector"] = [h.extra.get("sector")]
        # sin una entidad o país vigilado, un término de amenaza solo no alcanza
        if not (enc["entidad_alta"] or enc["entidad"] or enc.get("pais")):
            puntaje = min(puntaje, UMBRAL - 1)
        return min(puntaje, 100), enc


def severidad(p: int) -> str:
    return "CRÍTICA" if p >= 85 else "ALTA" if p >= 70 else "MEDIA"


# ======================================================================= almacenamiento
def abrir_base() -> sqlite3.Connection:
    db = sqlite3.connect(BASE)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS vistos(
            clave TEXT PRIMARY KEY, fuente TEXT, url TEXT, titulo TEXT, sha256 TEXT,
            puntaje INTEGER, primera_vez TEXT, ultima_vez TEXT, notificado INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS estado(clave TEXT PRIMARY KEY, valor TEXT);
        CREATE TABLE IF NOT EXISTS corridas(
            inicio TEXT, fin TEXT, recolectados INTEGER, nuevos INTEGER, alertas INTEGER,
            informes_opencti INTEGER, errores TEXT, envio TEXT);
    """)
    return db


def clave(h: fuentes.Hallazgo) -> str:
    return hashlib.sha256(f"{h.fuente}|{h.url}".encode()).hexdigest()


def guardar_evidencia(h: fuentes.Hallazgo, puntaje: int, enc: dict, analisis=None) -> Path:
    dia = EVIDENCIAS / datetime.now(ZONA).strftime("%Y-%m-%d")
    dia.mkdir(parents=True, exist_ok=True)
    ruta = dia / f"{clave(h)[:16]}.json"
    ruta.write_text(json.dumps({**asdict(h), "puntaje": puntaje, "coincidencias": enc, "tlp": TLP,
                                "analisis": asdict(analisis) if analisis else None},
                               ensure_ascii=False, indent=2), encoding="utf-8")
    return ruta


def estado(db, k, defecto=None):
    fila = db.execute("SELECT valor FROM estado WHERE clave=?", (k,)).fetchone()
    return fila[0] if fila else defecto


def fijar_estado(db, k, v):
    db.execute("INSERT INTO estado VALUES(?,?) ON CONFLICT(clave) DO UPDATE SET valor=excluded.valor", (k, v))


# ======================================================================= informes
_ICONO = {"CRÍTICA": "🔴", "ALTA": "🟠", "MEDIA": "🟡", "BAJA": "⚪"}
_GRAV_IA = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MEDIA", "baja": "BAJA"}


def severidad_final(p: int, a) -> str:
    """La gravedad que estimó la IA manda; si no hay IA, se usa el puntaje por reglas."""
    return _GRAV_IA.get(getattr(a, "gravedad", ""), severidad(p))


def encabezado(alertas: list, descartados: int, errores: dict, ahora: datetime) -> str:
    cuenta = {}
    for h, p, enc, a, ev in alertas:
        s = severidad_final(p, a)
        cuenta[s] = cuenta.get(s, 0) + 1
    l = [f"🛡️ SICDA · Monitor web / deep / dark · {TLP}",
         f"Corrida {ahora:%d/%m/%Y %H:%M} · {len(alertas)} alerta(s) nueva(s)",
         " · ".join(f"{_ICONO[s]} {s}: {n}" for s, n in cuenta.items())]
    if descartados:
        l.append(f"Descartados por el agente como no relevantes: {descartados}")
    if errores:
        l.append("⚠️ Fuentes con error: " + ", ".join(errores))
    if len(alertas) > MAX_EN_MENSAJE:
        l.append(f"Se envían las {MAX_EN_MENSAJE} más graves; el resto queda en la evidencia del servidor.")
    return "\n".join(l)


def mensaje_hallazgo(h, p: int, enc: dict, a) -> str:
    sev = severidad_final(p, a)
    l = [f"{_ICONO[sev]} {sev} · {h.fuente} · puntaje {p}", h.titulo[:160], ""]
    if a.entidad_afectada:
        l.append(f"Entidad: {a.entidad_afectada}")
    if a.resumen:
        l.append(f"Qué es: {a.resumen}")
    else:
        terminos = enc["entidad_alta"] + enc["entidad"] + enc.get("pais", []) + enc["amenaza"]
        l.append(f"Coincide: {', '.join(terminos[:8])}")
    if a.ttps:
        l.append("TTP (MITRE ATT&CK):")
        l += [f" • {t['id']} {t['nombre']} ({t['tactica']})" for t in a.ttps[:4]]
    actor = a.actor or (h.extra.get("grupo") if h.fuente == "ransomware_live" else "")
    if actor:
        l.append(f"Actor: {actor}")
    if a.credibilidad:
        l.append(f"Credibilidad: {a.credibilidad}")
    if a.recomendacion:
        l.append(f"Acción sugerida: {a.recomendacion}")
    if h.publicado:
        l.append(f"Publicado: {h.publicado}")
    l += ["", f"🔗 {h.url}"]
    for extra in ("ficha", "captura"):
        if h.extra.get(extra):
            l.append(f"{extra.capitalize()}: {h.extra[extra]}")
    for enlace in h.extra.get("enlaces", [])[:3]:
        l.append(f"Enlace citado: {enlace}")
    motor = a.motor if a.motor != "reglas" else f"reglas ({a.nota})" if a.nota else "reglas"
    l.append(f"SHA-256 {h.sha256_contenido[:16]}… · {h.capturado} · análisis: {motor}")
    if ".onion" in h.url:
        l.append("Abrir solo con Tor Browser, en un equipo aislado. No interactuar.")
    return "\n".join(l)


def informe_opencti(r: dict) -> str:
    def bloque(titulo, items, n=10):
        if not items:
            return [f"{titulo}: —"]
        return [f"{titulo}:"] + [f" • {x}" for x in items[:n]] + ([f" • …y {len(items) - n} más"] if len(items) > n else [])
    l = [f"🧠 SICDA · Informe OpenCTI · {r['tlp']}",
         f"{r['nombre']}", f"Confianza: {r['confianza']} · Publicado: {r['publicado']}"]
    if r["descripcion"]:
        l.append(r["descripcion"][:600])
    l += [""] + bloque("IoC", r["iocs"]) + bloque("TTP (ATT&CK)", r["ttps"]) \
        + bloque("Posible atribución", r["atribucion"]) + (bloque("CVE", r["cves"]) if r["cves"] else [])
    l += ["", f"Ver en OpenCTI: {r['enlace']}"] + [f"Referencia: {u}" for u in r["referencias"][:3]]
    return "\n".join(l)


# ======================================================================= ciclo
def corrida(seco: bool = False, solo: list[str] | None = None) -> int:
    inicio = datetime.now(ZONA)
    cfg = json.loads(PALABRAS.read_text(encoding="utf-8"))
    reglas = Reglas(cfg)
    ses = fuentes.Sesiones(os.environ.get("TOR_PROXY", ""))
    db = abrir_base()
    canal = "consola" if seco else None

    recolectados, errores = [], {}
    for nombre, fn in fuentes.RECOLECTORES.items():
        if solo and nombre not in solo:
            continue
        try:
            res = fn(ses, cfg)
            recolectados += res
            print(f"[+] {nombre}: {len(res)} elementos")
        except Exception as e:  # noqa: BLE001 — una fuente caída no frena las demás
            errores[nombre] = str(e)[:200]
            print(f"[-] {nombre}: {e}", file=sys.stderr)

    ahora_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    nuevos, candidatos = 0, []
    for h in recolectados:
        k = clave(h)
        previo = db.execute("SELECT notificado FROM vistos WHERE clave=?", (k,)).fetchone()
        if previo:
            db.execute("UPDATE vistos SET ultima_vez=? WHERE clave=?", (ahora_utc, k))
            if previo[0]:
                continue
        else:
            nuevos += 1
        p, enc = reglas.evaluar(h)
        if not previo:
            db.execute("INSERT INTO vistos VALUES(?,?,?,?,?,?,?,?,0)",
                       (k, h.fuente, h.url, h.titulo[:300], h.sha256_contenido, p, ahora_utc, ahora_utc))
        if p >= UMBRAL:
            candidatos.append((h, p, enc))
    candidatos.sort(key=lambda c: -c[1])

    # --------------------------------------------------- agente: relevancia, TTP y reporte breve
    alertas, descartados = [], []
    for i, (h, p, enc) in enumerate(candidatos):
        if i < IA_MAX:
            a = agente.analizar(h)
        else:
            a = agente.Analisis(ttps=agente.ttps_por_reglas(f"{h.titulo} {h.texto}"),
                                nota=f"más de {IA_MAX} candidatos en la corrida")
        ev = guardar_evidencia(h, p, enc, a)
        (alertas if a.relevante else descartados).append((h, p, enc, a, ev))
    orden = {"CRÍTICA": 0, "ALTA": 1, "MEDIA": 2, "BAJA": 3}
    alertas.sort(key=lambda x: (orden[severidad_final(x[1], x[3])], -x[1]))
    print(f"[*] agente ({agente.proveedor()}): {len(alertas)} relevantes, {len(descartados)} descartados")
    if not seco and descartados:
        db.executemany("UPDATE vistos SET notificado=2 WHERE clave=?", [(clave(d[0]),) for d in descartados])

    envios = {}
    if alertas:
        res = notificar.enviar(encabezado(alertas, len(descartados), errores, inicio), canal)
        envios["encabezado"] = res
        enviados = []
        for h, p, enc, a, ev in alertas[:MAX_EN_MENSAJE]:
            r = notificar.enviar(mensaje_hallazgo(h, p, enc, a), canal)
            if any(v == "ok" for v in r.values()):
                enviados.append(h)
            else:
                envios[f"error:{clave(h)[:8]}"] = r
        enviados += [x[0] for x in alertas[MAX_EN_MENSAJE:]] if enviados else []
        if not seco and enviados:
            db.executemany("UPDATE vistos SET notificado=1 WHERE clave=?", [(clave(h),) for h in enviados])
    elif os.environ.get("NOTIF_SIN_NOVEDADES", "0") == "1":
        txt = f"🛡️ SICDA · {inicio:%d/%m %H:%M} · sin hallazgos nuevos ({len(recolectados)} revisados)"
        if errores:
            txt += "\n⚠️ Fuentes con error: " + ", ".join(errores)
        envios["latido"] = notificar.enviar(txt, canal)

    # --------------------------------------------------- OpenCTI: informes con confianza >= umbral
    n_octi = 0
    if octi.configurado() and (not solo or "opencti" in solo):
        desde = estado(db, "opencti_desde",
                       (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="seconds"))
        try:
            for rep in octi.informes_nuevos(desde):
                res = notificar.enviar(informe_opencti(octi.resumir(rep)), canal)
                envios[f"opencti:{rep['id']}"] = res
                if not seco and any(v == "ok" for v in res.values()):
                    fijar_estado(db, "opencti_desde", rep["created_at"])
                n_octi += 1
        except Exception as e:  # noqa: BLE001
            errores["opencti"] = str(e)[:200]
            print(f"[-] opencti: {e}", file=sys.stderr)

    if not seco:
        db.execute("INSERT INTO corridas VALUES(?,?,?,?,?,?,?,?)",
                   (inicio.isoformat(timespec="seconds"), datetime.now(ZONA).isoformat(timespec="seconds"),
                    len(recolectados), nuevos, len(alertas), n_octi,
                    json.dumps(errores, ensure_ascii=False), json.dumps(envios, ensure_ascii=False)))
        db.commit()
    else:
        db.rollback()
    db.close()
    print(f"[=] {len(recolectados)} revisados · {nuevos} nuevos · {len(alertas)} alertas · "
          f"{n_octi} informes OpenCTI · envíos: {envios or 'ninguno'}")
    return 0


def proxima(ahora: datetime) -> datetime:
    candidatos = []
    for dia in (0, 1):
        for h in HORARIOS:
            hh, mm = map(int, h.split(":"))
            t = (ahora + timedelta(days=dia)).replace(hour=hh, minute=mm, second=0, microsecond=0)
            if t > ahora:
                candidatos.append(t)
    return min(candidatos)


def daemon() -> None:
    print(f"[*] Monitor SICDA activo · horarios {', '.join(HORARIOS)} ({ZONA.key})")
    while True:
        t = proxima(datetime.now(ZONA))
        print(f"[*] Próxima corrida: {t:%d/%m/%Y %H:%M}")
        while (falta := (t - datetime.now(ZONA)).total_seconds()) > 0:
            time.sleep(min(falta, 300))
        try:
            corrida()
        except Exception:  # noqa: BLE001 — el daemon no se cae por una corrida fallida
            traceback.print_exc()


def main() -> int:
    ap = argparse.ArgumentParser(description="Monitor dark/deep web de SICDA")
    modo = ap.add_mutually_exclusive_group(required=True)
    modo.add_argument("--ahora", action="store_true", help="una corrida y termina")
    modo.add_argument("--daemon", action="store_true", help="corre en los HORARIOS configurados")
    ap.add_argument("--seco", action="store_true", help="imprime el informe sin enviarlo ni marcar como visto")
    ap.add_argument("--fuentes", help="lista separada por comas (" + ",".join(fuentes.RECOLECTORES) + ",opencti)")
    a = ap.parse_args()
    if a.daemon:
        daemon()
        return 0
    return corrida(seco=a.seco, solo=a.fuentes.split(",") if a.fuentes else None)


if __name__ == "__main__":
    sys.exit(main())
