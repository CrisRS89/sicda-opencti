"""Recolectores del monitor dark/deep web de SICDA.

Cada recolector devuelve una lista de `Hallazgo`: un dato crudo con su fuente, su URL (la evidencia)
y el texto sobre el que se buscan las palabras clave. No decide si es relevante; eso lo hace
monitor_darkweb.py. Si una fuente falla, se registra el error y el ciclo sigue con las demás.

Fuentes:
  ransomware_live  Víctimas publicadas en los sitios de filtración de los grupos de ransomware
                   (dark web), agregadas por ransomware.live. Sin API key.
  ahmia            Buscador de servicios .onion (índice de la red Tor) accesible por clearnet.
  telegram         Vista web pública t.me/s/<canal> de los canales configurados.
  onion            Buscadores .onion configurados, solo si hay Tor (TOR_PROXY).
  noticias         Google News RSS: lo que ya salió en prensa sobre las entidades vigiladas.
"""
from __future__ import annotations

import hashlib
import html
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote_plus, unquote, urljoin

import requests

UA = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
TIMEOUT = 40

# Fuentes que cuentan como dark/deep web (suman puntaje).
FUENTES_DARK = {"ransomware_live", "ahmia", "onion", "telegram"}


@dataclass
class Hallazgo:
    fuente: str
    titulo: str
    url: str
    texto: str
    publicado: str = ""
    extra: dict = field(default_factory=dict)
    capturado: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    sha256_contenido: str = ""   # hash del contenido crudo tal como llegó (cadena de custodia)

    def __post_init__(self):
        if not self.sha256_contenido:
            self.sha256_contenido = hashlib.sha256(
                f"{self.titulo}\n{self.texto}".encode("utf-8", "ignore")).hexdigest()


def _limpiar(s: str) -> str:
    s = re.sub(r"<br\s*/?>", "\n", s or "", flags=re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"[ \t\r\f\v]+", " ", html.unescape(s)).strip()


class Sesiones:
    """Una sesión para clearnet y otra (opcional) que sale por Tor para las direcciones .onion."""

    def __init__(self, tor_proxy: str = ""):
        self.web = requests.Session()
        self.web.headers.update({"User-Agent": UA, "Accept-Language": "es-AR,es;q=0.9,en;q=0.8"})
        self.tor = None
        if tor_proxy:
            self.tor = requests.Session()
            self.tor.headers.update({"User-Agent": UA})
            self.tor.proxies = {"http": tor_proxy, "https": tor_proxy}

    def get(self, url: str, **kw) -> requests.Response:
        ses = self.tor if (".onion" in url and self.tor) else self.web
        if ".onion" in url and not self.tor:
            raise RuntimeError("URL .onion sin TOR_PROXY configurado")
        r = ses.get(url, timeout=kw.pop("timeout", TIMEOUT), **kw)
        r.raise_for_status()
        return r


# ---------------------------------------------------------------- ransomware.live
def ransomware_live(ses: Sesiones, cfg: dict) -> list[Hallazgo]:
    """Últimas víctimas publicadas por los grupos de ransomware (API pública v2)."""
    datos = ses.get("https://api.ransomware.live/v2/recentvictims").json()
    salida = []
    for v in datos if isinstance(datos, list) else []:
        victima = v.get("victim") or v.get("post_title") or ""
        grupo = v.get("group") or v.get("group_name") or ""
        pais = v.get("country") or ""
        sector = v.get("activity") or ""
        url = v.get("url") or v.get("post_url") or v.get("claim_url") or ""
        if not url:
            url = f"https://www.ransomware.live/group/{quote_plus(grupo)}"
        texto = " | ".join(x for x in [
            f"víctima: {victima}", f"dominio: {v.get('domain', '')}", f"grupo: {grupo}",
            f"país: {pais}", f"sector: {sector}", _limpiar(v.get("description") or "")] if x)
        salida.append(Hallazgo(
            fuente="ransomware_live", titulo=f"[{grupo}] {victima}", url=url, texto=texto,
            publicado=v.get("attackdate") or v.get("discovered") or "",
            extra={"grupo": grupo, "pais": pais, "sector": sector,
                   "ficha": f"https://www.ransomware.live/group/{quote_plus(grupo)}",
                   "captura": v.get("screenshot") or ""}))
    return salida


# ---------------------------------------------------------------- Ahmia
_AHMIA = "https://ahmia.fi"
_RE_HIDDEN = re.compile(r'<input[^>]*type="hidden"[^>]*>', re.I)
_RE_ATTR = re.compile(r'(name|value)="([^"]*)"', re.I)
_RE_RESULT = re.compile(r'<li class="result">(.*?)</li>', re.S | re.I)
_RE_A = re.compile(r'<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.S | re.I)
_RE_P = re.compile(r"<p>(.*?)</p>", re.S | re.I)


def _ahmia_token(ses: Sesiones) -> dict:
    """Ahmia exige un parámetro oculto del formulario de la portada (anti-bot)."""
    portada = ses.get(_AHMIA + "/").text
    params = {}
    for tag in _RE_HIDDEN.findall(portada):
        attrs = dict((k.lower(), v) for k, v in _RE_ATTR.findall(tag))
        if attrs.get("name"):
            params[attrs["name"]] = attrs.get("value", "")
    return params


def parsear_ahmia(pagina: str, consulta: str) -> list[Hallazgo]:
    salida = []
    for bloque in _RE_RESULT.findall(pagina):
        a = _RE_A.search(bloque)
        if not a:
            continue
        href, titulo = a.group(1), _limpiar(a.group(2))
        m = re.search(r"redirect_url=([^&\"]+)", href)
        url = unquote(m.group(1)) if m else urljoin(_AHMIA, html.unescape(href))
        p = _RE_P.search(bloque)
        desc = _limpiar(p.group(1)) if p else ""
        salida.append(Hallazgo(fuente="ahmia", titulo=titulo or url, url=url,
                               texto=f"{titulo} | {desc}", extra={"consulta": consulta}))
    return salida


def ahmia(ses: Sesiones, cfg: dict) -> list[Hallazgo]:
    token = _ahmia_token(ses)
    salida = []
    for q in cfg.get("consultas_darkweb", []):
        r = ses.get(_AHMIA + "/search/", params={"q": q, **token})
        salida += parsear_ahmia(r.text, q)
    return salida


# ---------------------------------------------------------------- Telegram (vista web pública)
_RE_TG_MSG = re.compile(
    r'<div class="tgme_widget_message [^"]*"[^>]*data-post="([^"]+)"(.*?)(?=<div class="tgme_widget_message_wrap|\Z)',
    re.S)
_RE_TG_TXT = re.compile(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', re.S)
_RE_TG_FECHA = re.compile(r'<time[^>]*datetime="([^"]+)"')
_RE_TG_LINKS = re.compile(r'href="(https?://[^"]+)"')


def parsear_telegram(pagina: str, canal: str) -> list[Hallazgo]:
    salida = []
    for post, cuerpo in _RE_TG_MSG.findall(pagina):
        t = _RE_TG_TXT.search(cuerpo)
        if not t:
            continue
        texto = _limpiar(t.group(1))
        f = _RE_TG_FECHA.search(cuerpo)
        enlaces = [u for u in _RE_TG_LINKS.findall(t.group(1)) if "t.me/" not in u][:5]
        salida.append(Hallazgo(
            fuente="telegram", titulo=f"@{canal}: {texto[:90]}", url=f"https://t.me/{post}",
            texto=texto, publicado=f.group(1) if f else "",
            extra={"canal": canal, "enlaces": enlaces}))
    return salida


def telegram(ses: Sesiones, cfg: dict) -> list[Hallazgo]:
    salida = []
    for canal in cfg.get("canales_telegram", []):
        canal = canal.strip().lstrip("@").replace("https://t.me/", "")
        r = ses.get(f"https://t.me/s/{canal}")
        salida += parsear_telegram(r.text, canal)
    return salida


# ---------------------------------------------------------------- buscadores .onion (Tor)
_RE_ONION = re.compile(r'<a[^>]*href="(https?://[a-z2-7]{56}\.onion[^"]*)"[^>]*>(.*?)</a>', re.S | re.I)


def onion(ses: Sesiones, cfg: dict) -> list[Hallazgo]:
    if not ses.tor or not cfg.get("buscadores_onion"):
        return []
    salida = []
    for plantilla in cfg["buscadores_onion"]:
        for q in cfg.get("consultas_darkweb", []):
            r = ses.get(plantilla.replace("{q}", quote_plus(q)), timeout=90)
            vistos = set()
            for url, titulo in _RE_ONION.findall(r.text):
                if url in vistos:
                    continue
                vistos.add(url)
                titulo = _limpiar(titulo)
                salida.append(Hallazgo(fuente="onion", titulo=titulo or url, url=url,
                                       texto=f"{titulo} | {url}", extra={"consulta": q, "buscador": plantilla}))
    return salida


# ---------------------------------------------------------------- Google News RSS
def parsear_rss(xml: str, consulta: str) -> list[Hallazgo]:
    salida = []
    for item in ET.fromstring(xml).iter("item"):
        titulo = item.findtext("title") or ""
        salida.append(Hallazgo(
            fuente="noticias", titulo=titulo, url=item.findtext("link") or "",
            texto=f"{titulo} | {_limpiar(item.findtext('description') or '')}",
            publicado=item.findtext("pubDate") or "", extra={"consulta": consulta}))
    return salida


def noticias(ses: Sesiones, cfg: dict) -> list[Hallazgo]:
    salida = []
    for q in cfg.get("consultas_noticias", []):
        r = ses.get("https://news.google.com/rss/search",
                    params={"q": q + " when:2d", "hl": "es-419", "gl": "AR", "ceid": "AR:es-419"})
        salida += parsear_rss(r.text, q)
    return salida


RECOLECTORES = {
    "ransomware_live": ransomware_live,
    "ahmia": ahmia,
    "telegram": telegram,
    "onion": onion,
    "noticias": noticias,
}
