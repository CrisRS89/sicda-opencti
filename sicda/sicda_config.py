"""Configuración centralizada SICDA: credenciales fuera del código.
Lee variables de entorno y, si existe, el archivo .env.sicda del mismo directorio."""
import os
from pathlib import Path

_env = Path(__file__).with_name(".env.sicda")
if _env.exists():
    for linea in _env.read_text(encoding="utf-8").splitlines():
        linea = linea.strip()
        if linea and not linea.startswith("#") and "=" in linea:
            k, v = linea.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

def _req(var):
    val = os.environ.get(var)
    if not val:
        raise SystemExit(f"[-] Falta la variable {var} (definila en .env.sicda o en el entorno).")
    return val

OPENCTI_URL = os.environ.get("OPENCTI_URL", "http://localhost:8080")
ORG_OBJETIVO = os.environ.get("SICDA_ORG_OBJETIVO", "Dirección de Ciberdefensa del Ejército Argentino")

def token(agente):          # explorador | validador | analista | respondedor
    return _req(f"SICDA_TOKEN_{agente.upper()}")

def gemini_key():   return _req("GEMINI_API_KEY")
def abuseipdb_key(): return _req("ABUSEIPDB_API_KEY")
