"""Diagnostica y repara el error 'Missing mandatory attribute for vocabulary' (pattern_type de Indicator)."""
import subprocess, logging
from pycti import OpenCTIApiClient
from sicda_config import OPENCTI_URL, token

admin_tok = subprocess.run(["docker", "exec", "sicda-opencti-1", "printenv", "APP__ADMIN__TOKEN"],
                           capture_output=True, text=True).stdout.strip()
admin = OpenCTIApiClient(OPENCTI_URL, admin_tok, log_level="error")
agente = OpenCTIApiClient(OPENCTI_URL, token("explorador"), log_level="error")
f = {"mode": "and", "filters": [{"key": "category", "values": ["pattern_type_ov"]}], "filterGroups": []}

ver_admin = sorted(v["name"] for v in admin.vocabulary.list(filters=f))
ver_agente = sorted(v["name"] for v in agente.vocabulary.list(filters=f))
print("[admin]  pattern_type:", ver_admin)
print("[agente] pattern_type:", ver_agente)

if "stix" not in ver_admin:
    print("[!] Falta 'stix' en el vocabulario (índice dañado por el apagado). Recreando valores estándar...")
    for n in ["stix", "pcre", "sigma", "snort", "suricata", "yara", "spl", "eql", "shodan", "tanium-signal", "sentinel-rule"]:
        if n not in ver_admin:
            admin.vocabulary.create(name=n, category="pattern_type_ov")
            print("    [+] creado", n)
elif "stix" not in ver_agente:
    print("[!] El vocabulario existe pero el agente no lo ve: problema de permisos del grupo del agente.")

try:
    ind = agente.indicator.create(name="SICDA prueba diagnóstico", pattern_type="stix",
                                  pattern="[ipv4-addr:value = '192.0.2.1']",
                                  x_opencti_main_observable_type="IPv4-Addr",
                                  indicator_types=["malicious-activity"], confidence=10, update=True)
    print("[✔] Indicador de prueba creado por el agente:", ind["id"])
    admin.stix_domain_object.delete(id=ind["id"])
    print("[✔] Prueba borrada. Ya podés relanzar el ciclo.")
except Exception as e:
    print("[-] Sigue fallando:", e)
