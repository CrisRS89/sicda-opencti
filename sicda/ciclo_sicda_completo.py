import os
import json
import time
from datetime import datetime
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] ========================================================")
print("[*] PANEL DE TRAZABILIDAD Y AUDITORÍA COGNITIVA - SICDA")
print("[*] ========================================================\n")

# CONFIGURACIÓN DE IDENTIDADES (TOKENS)
opencti_url = OPENCTI_URL
token_explorador = token("explorador")
token_analista = token("analista")

LLM = os.environ.get("SICDA_LLM", "gemini").lower()          # gemini | ollama
OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")


def _modelo_ollama():
    """SICDA_OLLAMA_MODELO si está definida; si no, el modelo más chico que tenga Ollama
    instalado (estos scripts corren en equipos de escritorio con poca RAM, así que el
    más chico es el que demora menos). Así funciona en cualquier máquina sin editar nada."""
    modelo = os.environ.get("SICDA_OLLAMA_MODELO", "").strip()
    if modelo:
        return modelo
    try:
        import re
        import requests

        r = requests.get(f"{OLLAMA_URL}/api/tags", timeout=10)
        r.raise_for_status()
        nombres = [m["name"] for m in r.json().get("models", [])]
        if not nombres:
            print("[!] Ollama no tiene ningún modelo descargado (ollama pull qwen2.5:3b)")

        def _params_b(nombre):
            m = re.search(r"(\d+(?:[.,]\d+)?)\s*b", nombre)
            return float(m.group(1).replace(",", ".")) if m else 999.0

        return min(nombres, key=_params_b) if nombres else "qwen2.5:3b"
    except Exception as e:
        print(f"[!] No pude listar los modelos de Ollama en {OLLAMA_URL}: {e}")
        return "qwen2.5:3b"


OLLAMA_MODELO = _modelo_ollama()
print(f"[*] Motor de IA: {LLM}" + (f" ({OLLAMA_MODELO}, local)" if LLM == "ollama" else ""))

try:
    client_exp = OpenCTIApiClient(opencti_url, token_explorador)
    client_ana = OpenCTIApiClient(opencti_url, token_analista)
    ai_client = genai.Client(api_key=gemini_key()) if LLM == "gemini" else None
    print("[+] Infraestructura y conectores de identidad inicializados correctamente.")
except Exception as e:
    print(f"[-] Error de conexión: {e}"); exit(1)

# Esquema Pydantic para capturar el razonamiento explícito de la IA
class AnalisisCognitivoSIEM(BaseModel):
    ip_maliciosa: str = Field(description="Dirección IPv4 de origen del ataque aislada del log.")
    tipo_ataque: str = Field(description="Clasificación del vector de ataque (Ej: SQL Injection, SSH Brute Force).")
    confianza_sugerida: int = Field(description="Score de certeza inicial (de 10 a 50) según la evidencia del log.")
    fundamentacion_ia: str = Field(description="Explicación detallada de por qué el modelo clasifica el ataque de esta forma y su riesgo potencial.")

prompt_sistema = (
    "Actúas como un Analista de Ciberinteligencia Militar. Tu tarea indispensable es "
    "analizar el log desestructurado, extraer la IP, clasificar el ataque y redactar una "
    "fundamentación técnica y cognitiva que justifique el nivel de riesgo y la confianza asignada."
)


def analizar(log):
    """Devuelve dict con ip_maliciosa, tipo_ataque, confianza_sugerida, fundamentacion_ia."""
    pregunta = f"Analizá semánticamente este registro de auditoría perimetral:\n{log}"
    if LLM == "ollama":
        import requests
        r = requests.post(f"{OLLAMA_URL}/api/chat", timeout=300, json={
            "model": OLLAMA_MODELO, "stream": False, "think": False,
            "format": AnalisisCognitivoSIEM.model_json_schema(),
            "options": {"temperature": 0.1},
            "messages": [{"role": "system", "content": prompt_sistema},
                         {"role": "user", "content": pregunta + "\nRespondé solo el JSON pedido, en español."}]})
        r.raise_for_status()
        datos = json.loads(r.json()["message"]["content"])
        datos["confianza_sugerida"] = max(10, min(50, int(datos.get("confianza_sugerida", 30))))
        return datos
    response = ai_client.models.generate_content(
        model=MODELO, contents=pregunta,
        config=types.GenerateContentConfig(system_instruction=prompt_sistema,
            response_mime_type="application/json", response_schema=AnalisisCognitivoSIEM, temperature=0.1))
    return json.loads(response.text)

# Cargar los logs masivos
ARCHIVO_LOG = os.environ.get("SICDA_LOG", "siem_bulk_alerts.log")
LOTE = int(os.environ.get("SICDA_LOTE", "15"))
DELAY = int(os.environ.get("SICDA_DELAY", "0" if os.environ.get("SICDA_LLM","gemini").lower()=="ollama" else "7"))  # 2.5-flash free tier ~10 RPM
with open(ARCHIVO_LOG, "r", encoding="utf-8") as f:
    todos_los_logs = [l for l in f if l.strip()]

# Tomamos un lote exacto de 15 para estructurar los 15 informes requeridos
DESDE = int(os.environ.get("SICDA_DESDE", "1"))  # caso inicial (1-based) para retomar
MODELO = os.environ.get("SICDA_MODELO", "gemini-2.5-flash-lite")
lote_15 = todos_los_logs[DESDE-1:DESDE-1+LOTE]
total_casos = len(lote_15)

# Obtener la identidad del Ejército Argentino como objetivo
_cache_orgs = {}
def org_de(nombre):
    if nombre not in _cache_orgs:
        _cache_orgs[nombre] = client_exp.identity.read(filters={"mode": "and", "filters": [{"key": "name", "values": [nombre]}], "filterGroups": []})
    return _cache_orgs[nombre]

def org_de_linea(linea):
    import re
    m = re.search(r"Organización: (.+?)\. Fuente", linea)
    return m.group(1) if m else ORG_OBJETIVO

print(f"[*] Iniciando el ciclo para {total_casos} casos. Control de tasa: {DELAY}s de delay.")

fecha_iso = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")

for idx, log in enumerate(lote_15, start=DESDE-1):
    print(f"\n[+] ==================== CASO OPERATIVO {idx+1:02d}/{total_casos} ====================")
    
    # -------------------------------------------------------------------------
    # TAREA DEL AGENTE EXPLORADOR (INGESTA E INTERPRETACIÓN DE IA)
    # -------------------------------------------------------------------------
    org_ea = org_de(org_de_linea(log))
    print(f"    Organización afectada: {org_ea['name'] if org_ea else 'NO ENCONTRADA'}")
    print(f"[*] [AGENTE EXPLORADOR] Enviando log crudo al motor de IA...")
    try:
        analisis = analizar(log)
        
        print(f"    [Evidencia IA] Tipo: {analisis['tipo_ataque']} | IP: {analisis['ip_maliciosa']}")
        print(f"    [Evidencia IA] Razonamiento: {analisis['fundamentacion_ia']}")
        
        # Inyección del Indicador firmada por el Explorador
        indicador = client_exp.indicator.create(
            name=f"IA SIEM: {analisis['tipo_ataque']}",
            description=f"ANALISIS COGNITIVO IA: {analisis['fundamentacion_ia']}",
            pattern_type="stix",
            indicator_types=["malicious-activity"],
            pattern=f"[ipv4-addr:value = '{analisis['ip_maliciosa']}']",
            x_opencti_main_observable_type="IPv4-Addr",
            confidence=analisis['confianza_sugerida'],
            update=True
        )
        print(f"    [✔ TRAZA EXPLORADOR] Indicador STIX inyectado con éxito. ID: {indicador['id']}")
        
        # Enlazar indicador con el Ejército Argentino
        if org_ea:
            client_exp.stix_core_relationship.create(
                fromId=indicador["id"],
                toId=org_ea["id"],
                relationship_type="related-to",
                description="Relación automática establecida por correlación de objetivos en la Red de Confianza.",
                update=True
            )
            print(f"    [✔ TRAZA EXPLORADOR] Enlace estructural 'related-to' -> '{org_ea['name']}' consolidado.")

        # -------------------------------------------------------------------------
        # TAREA DEL AGENTE ANALISTA (GENERACIÓN DEL REPORTE CONTENEDOR)
        # -------------------------------------------------------------------------
        print(f"[*] [AGENTE ANALISTA] Generando Informe STIX 2.1 formal para el Caso {idx+1:02d}...")
        
        titulo_informe = f"Informe Técnico SICDA {idx+1:02d} - Amenaza IP [{analisis['ip_maliciosa']}]"
        
        # El Analista empaqueta los objetos dentro de un contenedor formal para evitar la pantalla en blanco
        lista_objetos = [indicador["id"]]
        if org_ea:
            lista_objetos.append(org_ea["id"])
            
        reporte = client_ana.report.create(
            name=titulo_informe,
            description=(
                f"### RESUMEN EJECUTIVO DE CIBERINTELIGENCIA\n\n"
                f"**Clasificación de la Amenaza:** {analisis['tipo_ataque']}\n"
                f"**Origen Técnico (IoC):** {analisis['ip_maliciosa']}\n\n"
                f"**DICTAMEN COGNITIVO DEL MODELO DE IA:**\n"
                f"{analisis['fundamentacion_ia']}\n\n"
                f"--- \n*Documento oficial de auditoría interna generado bajo normas STIX 2.1.*"
            ),
            published=fecha_iso,
            report_types=["threat-report"],
            confidence=85, # Simula que ya pasó por la fase de validación táctica
            objects=lista_objetos,
            update=True
        )
        print(f"    [✔ TRAZA ANALISTA] Objeto 'Report' STIX creado correctamente. ID: {reporte['id']}")
        
        # Resguardo de tiempo para la API gratuita de Google
        time.sleep(DELAY)
        
    except Exception as e:
        print(f"    [-] Fallo en procesamiento del Caso {idx+1:02d}: {e}")
        if "RESOURCE_EXHAUSTED" in str(e) and "PerDay" in str(e):
            print(f"[!] Cuota DIARIA de {MODELO} agotada. Retomá con: SICDA_DESDE={idx+1} (o cambiá SICDA_MODELO).")
            break
        if "429" in str(e) or "RESOURCE_EXHAUSTED" in str(e):
            print("[!] Activando resguardo de cuota. Esperando 15 segundos...")
            time.sleep(15)

print(f"\n[+] CICLO GLOBAL DE AUDITORÍA CONCLUIDO: {total_casos} Casos procesados con trazabilidad cruzada e IA.")
