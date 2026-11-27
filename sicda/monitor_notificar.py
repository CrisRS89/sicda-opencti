"""Envío de informes del monitor SICDA a los destinatarios (Telegram recomendado; también WhatsApp).

Canales (variable NOTIF_CANAL):
  whatsapp_cloud  API oficial de WhatsApp Business (Meta). Fuera de la ventana de 24 h
                  Meta solo deja mandar PLANTILLAS aprobadas: configurá WA_PLANTILLA para eso.
  callmebot       Servicio gratuito no oficial. Cada número se registra una vez y recibe su apikey.
                  El texto pasa por un tercero: no usarlo con información clasificada.
  telegram        Bot de Telegram a uno o más chat_id. Recomendado: gratis y sin plantillas.
  consola         Imprime el informe (pruebas y modo --seco).
"""
from __future__ import annotations

import os
import re
import time

import requests

LIMITE = 3500   # WhatsApp admite 4096 caracteres por mensaje; se deja margen


def _partir(texto: str, limite: int = LIMITE) -> list[str]:
    """Corta en bloques por línea para no partir un hallazgo a la mitad."""
    partes, actual = [], ""
    for linea in texto.splitlines(keepends=True):
        if len(actual) + len(linea) > limite and actual:
            partes.append(actual)
            actual = ""
        actual += linea
    if actual:
        partes.append(actual)
    if len(partes) > 1:
        partes = [f"({i}/{len(partes)})\n{p}" for i, p in enumerate(partes, 1)]
    return partes


def _lista(var: str) -> list[str]:
    return [x.strip() for x in os.environ.get(var, "").split(",") if x.strip()]


def destinos() -> list[str]:
    return _lista("NOTIF_DESTINOS")


# ------------------------------------------------------------------ canales
def _whatsapp_cloud(numero: str, texto: str) -> None:
    ver = os.environ.get("WA_API_VERSION", "v21.0")
    url = f"https://graph.facebook.com/{ver}/{os.environ['WA_PHONE_NUMBER_ID']}/messages"
    cab = {"Authorization": f"Bearer {os.environ['WA_TOKEN']}"}
    para = re.sub(r"\D", "", numero)
    plantilla = os.environ.get("WA_PLANTILLA", "")
    for parte in _partir(texto):
        if plantilla:
            # Los parámetros de plantilla no admiten saltos de línea ni más de 4 espacios seguidos.
            plano = re.sub(r"\s{2,}", " ", parte.replace("\n", " · "))[:1000]
            cuerpo = {"messaging_product": "whatsapp", "to": para, "type": "template",
                      "template": {"name": plantilla,
                                   "language": {"code": os.environ.get("WA_IDIOMA", "es_AR")},
                                   "components": [{"type": "body",
                                                   "parameters": [{"type": "text", "text": plano}]}]}}
        else:
            cuerpo = {"messaging_product": "whatsapp", "to": para, "type": "text",
                      "text": {"body": parte, "preview_url": False}}
        r = requests.post(url, json=cuerpo, headers=cab, timeout=30)
        if r.status_code >= 300:
            raise RuntimeError(f"WhatsApp Cloud {r.status_code}: {r.text[:300]}")


def _callmebot(numero: str, texto: str, apikey: str) -> None:
    for parte in _partir(texto, 1500):
        r = requests.get("https://api.callmebot.com/whatsapp.php",
                         params={"phone": numero, "text": parte, "apikey": apikey}, timeout=30)
        if r.status_code >= 300 or "ERROR" in r.text.upper():
            raise RuntimeError(f"CallMeBot {r.status_code}: {r.text[:200]}")
        time.sleep(3)   # CallMeBot limita la frecuencia por número


def _telegram(chat_id: str, texto: str) -> None:
    url = f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}/sendMessage"
    for parte in _partir(texto):
        r = requests.post(url, json={"chat_id": chat_id, "text": parte,
                                     "disable_web_page_preview": True}, timeout=30)
        if r.status_code >= 300:
            raise RuntimeError(f"Telegram {r.status_code}: {r.text[:200]}")


def enviar(texto: str, canal: str | None = None) -> dict:
    """Manda el informe a todos los destinos. Devuelve {destino: 'ok' | 'error: ...'}.
    Un destino que falla no impide que les llegue a los demás."""
    canal = canal or os.environ.get("NOTIF_CANAL", "consola")
    resultado = {}
    if canal == "consola":
        print("\n" + "=" * 70 + "\n" + texto + "\n" + "=" * 70)
        return {"consola": "ok"}

    lista = _lista("TELEGRAM_CHAT_IDS") if canal == "telegram" else destinos()
    claves = _lista("CALLMEBOT_APIKEYS")
    if not lista:
        raise SystemExit("[-] No hay destinatarios: definí NOTIF_DESTINOS (o TELEGRAM_CHAT_IDS).")
    for i, dest in enumerate(lista):
        try:
            if canal == "whatsapp_cloud":
                _whatsapp_cloud(dest, texto)
            elif canal == "callmebot":
                if i >= len(claves):
                    raise RuntimeError("falta su apikey en CALLMEBOT_APIKEYS (mismo orden que NOTIF_DESTINOS)")
                _callmebot(dest, texto, claves[i])
            elif canal == "telegram":
                _telegram(dest, texto)
            else:
                raise RuntimeError(f"canal desconocido: {canal}")
            resultado[dest] = "ok"
        except Exception as e:   # noqa: BLE001 — se reporta y se sigue con el próximo destino
            resultado[dest] = f"error: {e}"
    return resultado
