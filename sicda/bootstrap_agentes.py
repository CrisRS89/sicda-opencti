"""Bootstrap post-reset SICDA:
 1) (opcional) importa el bundle STIX de organizaciones vía API
 2) crea los 4 usuarios de servicio de los agentes en el grupo 'Connectors'
 3) emite un token nuevo por agente y escribe .env.sicda
Uso:  python bootstrap_agentes.py --docker-env ../.env [--bundle sicda_organizaciones_stix21.json]
"""
import argparse, os, sys
from pathlib import Path
from pycti import OpenCTIApiClient

AGENTES = ["explorador", "validador", "analista", "respondedor"]
DOMINIO = "sicda.local"

ap = argparse.ArgumentParser()
ap.add_argument("--docker-env", default=".env", help=".env del docker-compose (lee OPENCTI_ADMIN_TOKEN)")
ap.add_argument("--url", default=os.environ.get("OPENCTI_URL", "http://localhost:8080"))
ap.add_argument("--bundle", help="Bundle STIX a importar por API (alternativa al botón Import data)")
ap.add_argument("--grupo", default="Connectors")
a = ap.parse_args()

admin_token = os.environ.get("OPENCTI_ADMIN_TOKEN")
if not admin_token and Path(a.docker_env).exists():
    for l in Path(a.docker_env).read_text().splitlines():
        if l.startswith("OPENCTI_ADMIN_TOKEN="):
            admin_token = l.split("=", 1)[1].strip().strip('"').strip("'")
if not admin_token:
    sys.exit("[-] No encuentro OPENCTI_ADMIN_TOKEN (pasá --docker-env o exportalo).")

c = OpenCTIApiClient(a.url, admin_token)
print("[+] Conectado como admin.")

if a.bundle:
    c.stix2.import_bundle_from_file(a.bundle, update=True)
    print(f"[+] Bundle importado: {a.bundle}")

f_nombre = lambda k, v: {"mode": "and", "filters": [{"key": k, "values": [v]}], "filterGroups": []}
grupo = c.group.read(filters=f_nombre("name", a.grupo))
if not grupo:
    sys.exit(f"[-] No existe el grupo '{a.grupo}'.")

lineas = [f"OPENCTI_URL={a.url}"]
for ag in AGENTES:
    email = f"agente.{ag}@{DOMINIO}"
    u = c.user.read(filters=f_nombre("user_email", email))
    if not u:
        u = c.user.create(
            name=f"Agente {ag.capitalize()} SICDA", user_email=email,
            description=f"Cuenta de servicio del Agente {ag.capitalize()} (SICDA).",
            groups=[grupo["id"]], user_service_account=True,
            user_confidence_level={"max_confidence": 100, "overrides": []},
        )
        print(f"[+] Usuario creado: {email}")
    else:
        print(f"[=] Usuario existente: {email} (se emite token nuevo)")
    t = c.user.create_token(user_id=u["id"], token_name=f"sicda-{ag}")
    lineas.append(f"SICDA_TOKEN_{ag.upper()}={t['plaintext_token']}")

lineas += ["SICDA_ORG_OBJETIVO=Dirección de Ciberdefensa del Ejército Argentino",
           "GEMINI_API_KEY=", "ABUSEIPDB_API_KEY="]
dest = Path(__file__).with_name(".env.sicda")
if dest.exists():   # preservar claves externas ya cargadas
    prev = dict(l.split("=", 1) for l in dest.read_text().splitlines() if "=" in l)
    lineas = [l if not l.endswith("=") or not prev.get(l[:-1]) else l + prev[l[:-1]] for l in lineas]
dest.write_text("\n".join(lineas) + "\n", encoding="utf-8")
os.chmod(dest, 0o600)
print(f"[+] Tokens escritos en {dest} (permisos 600). Completá GEMINI_API_KEY y ABUSEIPDB_API_KEY con claves NUEVAS.")
