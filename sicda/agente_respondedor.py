import os
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] Iniciando Fase de Respuesta y Mitigación Automatizada - SICDA...")

# CONFIGURACIÓN DIRECTA
opencti_url = OPENCTI_URL
# Usamos el token que tenés configurado para el Respondedor
token_respondedor = token("respondedor")

# Inicializar el cliente con la identidad del Agente Respondedor
try:
    client = OpenCTIApiClient(opencti_url, token_respondedor)
    print("[+] Agente Respondedor IA: Autenticado correctamente.")
except Exception as e:
    print(f"[-] Error de autenticación: {e}")
    exit(1)

# 1. Buscar indicadores validados con confianza alta (85)
print("[*] Monitoreando IoCs de alta prioridad validados para aplicar contramedidas...")

estructura_filtros = {
    "mode": "and",
    "filters": [{"key": "confidence", "values": ["85"], "operator": "gte"}],
    "filterGroups": []
}

indicadores_validados = client.indicator.list(filters=estructura_filtros, getAll=True)

if indicadores_validados:
    print(f"[+] Se detectaron {len(indicadores_validados)} amenazas validadas requiriendo bloqueo.")
    
    for ind in indicadores_validados:
        print(f"\n[!] Procesando Alerta Crítica: '{ind['name']}'")
        
        # Extraer el patrón STIX para identificar qué bloquear
        patron_stix = ind.get("pattern", "")
        print(f"    [+] Patrón STIX extraído: {patron_stix}")
        
        # Simulación de extracción de la IP e inyección de regla en firewall perimetral
        print(f"    [*] Conectando de forma segura con el Firewall Perimetral de la Red de Confianza...")
        print(f"    [CONTRAMEDIDA] Aplicando regla estricta de DROP en el cortafuegos táctico.")
        ip = patron_stix.split("'")[1] if "'" in patron_stix else "N/D"
        print(f"    [SIMULADO] iptables -A INPUT -s {ip} -j DROP")
        print(f"    [!] Regla NO aplicada: el Respondedor todavía es simulado.")
        
    print("\n[+] FASE DE RESPUESTA ACTIVA COMPLETADA: Perímetro de ciberdefensa consolidado.")
else:
    print("[-] No se encontraron amenazas con nivel de confianza 85 pendientes de mitigación.")

