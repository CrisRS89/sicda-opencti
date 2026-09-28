"""Genera un log SIEM de EJERCICIO con IoCs REALES y actuales de fuentes públicas.
Las IPs, puertos y familias de malware son reales (abuse.ch / blocklist.de);
el evento "contra un activo propio" es simulado y queda marcado [EJERCICIO].
Salida: siem_real_50.log (mismo formato que siem_bulk_alerts.log) + siem_real_50_fuentes.json
Uso:    python3 generar_eventos_reales.py [--total 50]
"""
import argparse, csv, io, json, random, sys
from datetime import datetime, timedelta, timezone
import requests

UA = {"User-Agent": "SICDA-ejercicio/1.0"}
UNIDADES = {
    "Dirección de Ciberdefensa del Ejército Argentino": ["Servidor_Planificación_Táctica", "Subred_Táctica_Comunicaciones"],
    "Dirección de Ciberdefensa de la Fuerza Aérea Argentina": ["Nodo_Control_Aéreo", "Base_Datos_Personal"],
    "Dirección de Ciberdefensa de la Armada Argentina": ["Red_Mando_Naval", "Servidor_Logística_Naval"],
    "Comando Conjunto de Ciberdefensa": ["Nodo_Ciberdefensa_Central", "SOC_Conjunto"],
}

def threatfox():
    r = requests.get("https://threatfox.abuse.ch/export/csv/recent/", headers=UA, timeout=30); r.raise_for_status()
    filas = [l for l in r.text.splitlines() if l and not l.startswith("#")]
    out = []
    for row in csv.reader(io.StringIO("\n".join(filas)), skipinitialspace=True):
        if len(row) < 11 or row[3] != "ip:port": continue
        ip, _, port = row[2].rpartition(":")
        out.append({"ip": ip, "port": port, "malware": row[7] or "desconocido", "threat": row[4],
                    "fuente": "ThreatFox (abuse.ch)", "ref": f"https://threatfox.abuse.ch/ioc/{row[1]}/",
                    "tipo": "c2"})
    return out

def feodo():
    r = requests.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json", headers=UA, timeout=30); r.raise_for_status()
    return [{"ip": d["ip_address"], "port": str(d.get("port", "")), "malware": d.get("malware", "botnet"),
             "threat": "botnet_cc", "fuente": "Feodo Tracker (abuse.ch)",
             "ref": f"https://feodotracker.abuse.ch/browse/host/{d['ip_address']}/", "tipo": "c2"} for d in r.json()]

def blocklist_de():
    r = requests.get("https://lists.blocklist.de/lists/ssh.txt", headers=UA, timeout=30); r.raise_for_status()
    ips = [l.strip() for l in r.text.splitlines() if l.count(".") == 3]
    random.shuffle(ips)
    return [{"ip": ip, "port": "22", "malware": "-", "threat": "ssh_bruteforce",
             "fuente": "blocklist.de (SSH)", "ref": "https://www.blocklist.de/en/view.html?ip=" + ip,
             "tipo": "ssh"} for ip in ips[:200]]

def linea(ts, ev, unidad, activo):
    if ev["tipo"] == "ssh":
        msg = (f"ALERT_IDS_4022: Múltiples intentos fallidos de autenticación SSH desde la IP remota {ev['ip']} "
               f"hacia el nodo central")
    else:
        msg = (f"SEC-WARN: Conexión saliente hacia infraestructura C2 conocida {ev['ip']}:{ev['port']} "
               f"(familia {ev['malware']}, tipo {ev['threat']})")
    return (f"[{ts}] [EJERCICIO] {msg}. Destino: {activo}. Organización: {unidad}. "
            f"Fuente IoC: {ev['fuente']}.\n")

ap = argparse.ArgumentParser(); ap.add_argument("--total", type=int, default=50)
a = ap.parse_args()

pool, vistos = {"c2": [], "ssh": []}, set()
for nombre, fn in (("ThreatFox", threatfox), ("Feodo", feodo), ("blocklist.de", blocklist_de)):
    try:
        datos = fn(); nuevos = 0
        for d in datos:
            if d["ip"] and d["ip"] not in vistos:
                vistos.add(d["ip"]); pool[d["tipo"]].append(d); nuevos += 1
        print(f"[+] {nombre}: {nuevos} IoCs")
    except Exception as e:
        print(f"[-] {nombre} no disponible: {e}")

# 60% C2 / 40% SSH, completando con lo que haya
n_c2 = min(len(pool["c2"]), round(a.total * 0.6))
eventos = pool["c2"][:n_c2] + pool["ssh"][:a.total - n_c2]
if len(eventos) < a.total:
    eventos += pool["c2"][n_c2:n_c2 + a.total - len(eventos)]
if not eventos:
    sys.exit("[-] Ninguna fuente respondió. Revisá conectividad a abuse.ch / blocklist.de.")
random.shuffle(eventos)

t0 = datetime.now(timezone.utc) - timedelta(minutes=len(eventos))
unidades = list(UNIDADES)
with open("siem_real_50.log", "w", encoding="utf-8") as f:
    for i, ev in enumerate(eventos):
        unidad = unidades[i % len(unidades)]
        ev["organizacion"], ev["activo"] = unidad, random.choice(UNIDADES[unidad])
        f.write(linea((t0 + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ"), ev, unidad, ev["activo"]))
json.dump(eventos, open("siem_real_50_fuentes.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print(f"[+] {len(eventos)} eventos escritos en siem_real_50.log (trazabilidad en siem_real_50_fuentes.json)")
