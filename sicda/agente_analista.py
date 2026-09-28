import os
from datetime import datetime
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] Iniciando Fase de Análisis y Reporte Formal STIX 2.1 - SICDA...")

# CONFIGURACIÓN DIRECTA
opencti_url = OPENCTI_URL
token_analista = token("analista")

# Inicializar el cliente con la identidad del Agente Analista
try:
    client = OpenCTIApiClient(opencti_url, token_analista)
    print("[+] Agente Analista IA: Autenticado correctamente.")
except Exception as e:
    print(f"[-] Error de autenticación: {e}")
    exit(1)

# 1. Recopilar el indicador validado (Confianza 85) que generaron los agentes anteriores
print("[*] Extrayendo elementos del Grafo para el empaquetado STIX...")

estructura_filtros = {
    "mode": "and",
    "filters": [{"key": "confidence", "values": ["85"]}],
    "filterGroups": []
}

indicadores_validados = client.indicator.list(filters=estructura_filtros)

if not indicadores_validados:
    print("[-] No se encontraron indicadores validados en 85 para procesar en el reporte.")
    exit(0)

# Tomamos el indicador del ejercicio
indicador = indicadores_validados[0]
print(f"[+] IoC localizado: '{indicador['name']}' (ID: {indicador['id']})")

# 2. Buscar la organización afectada (Ejército Argentino) para incluirla en el reporte
filtros_ea = {
    "mode": "and",
    "filters": [{"key": "name", "values": [ORG_OBJETIVO]}],
    "filterGroups": []
}
organizacion_ea = client.identity.read(filters=filtros_ea)

# Lista de elementos de conocimiento (objetos STIX) que van a quedar contenidos dentro del reporte
objetos_para_reporte = [indicador["id"]]
if organizacion_ea:
    objetos_para_reporte.append(organizacion_ea["id"])

# 3. Crear el Objeto 'Report' nativo en STIX 2.1 / OpenCTI
print("[*] Compilando Reporte STIX 2.1 reglamentario...")

fecha_actual = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

try:
    reporte_stix = client.report.create(
        name="Informe Técnico de Ciberdefensa: Operación Vigilancia Terrestre",
        description=(
            "Reporte formal generado automáticamente por el módulo Analista del SICDA. "
            "Contiene la traza completa del IoC de Comando y Control (C2) detectado por telemetría exploratoria, "
            "validado mediante enriquecimiento de Cyber Threat Intelligence y mitigado en el perímetro de la fuerza."
        ),
        published=fecha_actual,
        report_types=["threat-report"],
        confidence=85,
        objects=objetos_para_reporte, # Guardamos los IDs dentro del contenedor del reporte
        update=True
    )
    print(f"[+] ¡ÉXITO! Objeto STIX 'Report' inyectado correctamente. ID: {reporte_stix['id']}")
    print("[+] FASE DE ANÁLISIS COMPLETADA: Incidente documentado bajo el estándar internacional.")
except Exception as e:
    print(f"[-] Error al generar el reporte STIX: {e}")
