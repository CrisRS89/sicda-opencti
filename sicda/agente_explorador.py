import os
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] Iniciando Sistema Integrado de Ciberdefensa Activa (SICDA)...")

# CONFIGURACIÓN DIRECTA
opencti_url = OPENCTI_URL
token_explorador = token("explorador")

# Inicializar el cliente de OpenCTI con la identidad del Agente Explorador
try:
    client = OpenCTIApiClient(opencti_url, token_explorador)
    print("[+] Agente Explorador IA: Autenticado correctamente en el repositorio central.")
except Exception as e:
    print(f"[-] Error de autenticación: {e}")
    exit(1)

# 1. Definir los datos de la amenaza detectada
ip_maliciosa = "198.51.100.42"
nombre_campana = "Operación Vigilancia Terrestre"

print(f"[!] Alerta de telemetría: Detectada infraestructura C2 potencial en la IP: {ip_maliciosa}")

# 2. Create el Indicador STIX 2.1
try:
    indicador = client.indicator.create(
        name=f"IP del Servidor C2 - {nombre_campana}",
        description="Dirección IP de Comando y Control detectada por el Agente Explorador mediante monitoreo pasivo.",
        pattern_type="stix",
            indicator_types=["malicious-activity"],
        pattern=f"[ipv4-addr:value = '{ip_maliciosa}']",
        x_opencti_main_observable_type="IPv4-Addr",
        confidence=30,
        update=True
    )
    print(f"[+] Objeto STIX 'Indicator' inyectado con éxito. ID: {indicador['id']}")
except Exception as e:
    print(f"[-] Error al crear el indicador STIX: {e}")
    exit(1)

# 3. Buscar la organización afectada en OpenCTI 6.X
print("[*] Correlacionando objetivo militar afectado en la Red de Confianza...")

estructura_filtros = {
    "mode": "and",
    "filters": [{"key": "name", "values": [ORG_OBJETIVO]}],
    "filterGroups": []
}

organizacion_ea = client.identity.read(filters=estructura_filtros)

if organizacion_ea:
    try:
        # Relación permitida por el estándar STIX entre Indicator y Organization
        relacion = client.stix_core_relationship.create(
            fromId=indicador["id"],
            toId=organizacion_ea["id"],
            relationship_type="related-to",
            description="Relación estructural establecida automáticamente por la telemetría del Agente Explorador.",
            confidence=30,
            update=True
        )
        print(f"[+] Relación STIX 'related-to' establecida con éxito con la entidad '{organizacion_ea['name']}'.")
        print("[+] FASE DE EXPLORACIÓN COMPLETADA: Datos consolidados para el Agente Validador.")
    except Exception as e:
        print(f"[-] Error al asociar la relación en el grafo: {e}")
else:
    print("[-] Alerta: No se encontró la entidad 'Ejército Argentino' en el grafo de OpenCTI.")
