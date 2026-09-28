import re, time, requests
from pycti import OpenCTIApiClient
from sicda_config import OPENCTI_URL, token
import os

print("[*] Fase de Validación - SICDA")
client = OpenCTIApiClient(OPENCTI_URL, token("validador"))
ABUSE_KEY = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
UMBRAL = int(os.environ.get("SICDA_UMBRAL_ABUSE", "75"))   # % AbuseIPDB para validar
MODO = "REAL (AbuseIPDB)" if ABUSE_KEY else "SIMULADO (sin ABUSEIPDB_API_KEY)"
print(f"[+] Autenticado. Modo de validación: {MODO}")

pendientes = client.indicator.list(
    filters={"mode": "and", "filters": [{"key": "confidence", "values": ["85"], "operator": "lt"}], "filterGroups": []},
    getAll=True)
print(f"[+] Indicadores con confianza < 85: {len(pendientes)}")

validados = descartados = 0
for ind in pendientes:
    m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", ind.get("pattern", ""))
    if not m:
        continue
    ip = m.group(1)
    if ABUSE_KEY:
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check",
                             headers={"Key": ABUSE_KEY, "Accept": "application/json"},
                             params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)
            r.raise_for_status()
            d = r.json()["data"]
            score, reportes = d["abuseConfidenceScore"], d["totalReports"]
        except Exception as e:
            print(f"    [-] {ip}: error AbuseIPDB ({e}); se deja pendiente"); continue
        evidencia = f"AbuseIPDB {score}% ({reportes} reportes, 90 días)"
        valida = score >= UMBRAL
        time.sleep(1)
    else:
        evidencia, valida = "validación simulada", True

    if valida:
        client.indicator.update_field(id=ind["id"], input={"key": "confidence", "value": ["85"]})
        validados += 1
        print(f"    [✔] {ip} -> 85 | {evidencia}")
    else:
        descartados += 1
        print(f"    [·] {ip} queda en {ind.get('confidence')} | {evidencia}")

print(f"\n[+] Validación completada: {validados} elevados a 85, {descartados} quedan en observación.")
