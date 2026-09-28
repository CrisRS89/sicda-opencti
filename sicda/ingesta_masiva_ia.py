import os
import json
import time # Importamos para controlar el tiempo
from google import genai
from google.genai import types
from pydantic import BaseModel, Field
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] ========================================================")
print("[*] MOTOR DE INGESTA MASIVA REGULADO (ANTI-429) - SICDA")
print("[*] ========================================================\n")

opencti_url = OPENCTI_URL
token_explorador = token("explorador")

try:
    octi_client = OpenCTIApiClient(opencti_url, token_explorador)
    ai_client = genai.Client(api_key=gemini_key())
    print("[+] Conectores e Infraestructura listos.")
except Exception as e:
    print(f"[-] Error de Inicialización: {e}"); exit(1)

class AnalisisAmenazaSTIX(BaseModel):
    ip_maliciosa: str = Field(description="Dirección IPv4 de origen extraída.")
    nombre_evento: str = Field(description="Clasificación del tipo de ataque.")
    descripcion_stix: str = Field(description="Breve análisis técnico para la descripción STIX.")
    confianza_inicial: int = Field(description="Score numérico de confianza (10 a 50) según severidad.")

prompt_sistema = (
    "Actúas como un Analista de Ciberinteligencia Militar. Procesá el log, "
    "extraé la IP atacante, clasificalo técnicamente y asigná un score de confianza inicial."
)

archivo_masivo = "siem_bulk_alerts.log"
with open(archivo_masivo, "r") as f:
    lineas_logs = f.readlines()

# Para la prueba regulada, procesemos un lote inicial controlado de 15 registros
# (Suficiente para demostrar la masividad en la entrega sin saturar la cuota por minuto)
lote_controlado = lineas_logs[:15]
total_logs = len(lote_controlado)

print(f"[*] Archivo cargado. Procesando un lote regulado de {total_logs} alertas consecutivas...")
print("[*] Aplicando retraso táctico de 4 segundos entre consultas para respetar cuotas...\n")

resultados_validos = []

for i, linea in enumerate(lote_controlado):
    print(f"[>] Evaluando analíticamente Registro #{i+1:02d}/{total_logs}...")
    
    try:
        response = ai_client.models.generate_content(
            model='gemini-2.5-flash',
            contents=f"Analizá este registro:\n{linea}",
            config=types.GenerateContentConfig(
                system_instruction=prompt_sistema,
                response_mime_type="application/json",
                response_schema=AnalisisAmenazaSTIX,
                temperature=0.1
            ),
        )
        datos = json.loads(response.text)
        print(f"    [+ IA] Extraída IP: {datos['ip_maliciosa']} | Evento: {datos['nombre_evento']}")
        resultados_validos.append(datos)
        
        # Pausa crítica de 4 segundos para mantener el promedio debajo de las 15 RPM de la capa gratis
        time.sleep(4)
        
    except Exception as e:
        print(f"    [-] Error en Registro #{i+1:02d}: {e}")
        print("[!] Tasa de peticiones al límite. Esperando 10 segundos de resguardo...")
        time.sleep(10)

print(f"\n[*] Análisis cognitivo completado. Inyectando ráfaga en OpenCTI...")

inyectados_exito = 0
for item in resultados_validos:
    try:
        octi_client.indicator.create(
            name=f"IA SIEM: {item['nombre_evento']}",
            description=item['descripcion_stix'],
            pattern_type="stix",
            indicator_types=["malicious-activity"],
            pattern=f"[ipv4-addr:value = '{item['ip_maliciosa']}']",
            x_opencti_main_observable_type="IPv4-Addr",
            confidence=item['confianza_inicial'],
            update=True
        )
        inyectados_exito += 1
    except Exception as e:
        print(f"[-] Error en ráfaga OpenCTI: {e}")

print(f"\n[+] INGESTA MASIVA CONTROLADA COMPLETADA CON ÉXITO.")
print(f"    - Registros Procesados con IA: {len(resultados_validos)}")
print(f"    - Indicadores STIX creados en OpenCTI: {inyectados_exito}")
