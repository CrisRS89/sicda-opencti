"""Puente OpenCTI → alertas del monitor SICDA.

Busca los informes (Report STIX) creados desde la última revisión con confianza mayor o igual a
OPENCTI_UMBRAL (por defecto 90) y arma un mensaje con sus IoC, las TTP (técnicas ATT&CK) y la posible
atribución (intrusion sets, actores, malware y campañas que el informe contiene).

Usa la API GraphQL directa con un token de solo lectura: no necesita pycti. Las consultas respetan
las trampas documentadas de la 7.260928.1 (ver docs/08-API-Y-TOKENS.md §4).
"""
from __future__ import annotations

import os

import requests

_CONSULTA = """
query Informes($filters: FilterGroup, $first: Int) {
  reports(first: $first, filters: $filters, orderBy: created_at, orderMode: asc) {
    edges { node {
      id name description published created_at confidence
      objectMarking { definition }
      objectLabel { value }
      externalReferences { edges { node { source_name url } } }
      objects(first: 300) { edges { node {
        ... on BasicObject { id entity_type }
        ... on Indicator { name pattern x_opencti_score }
        ... on StixCyberObservable { observable_value }
        ... on AttackPattern { name x_mitre_id }
        ... on IntrusionSet { name }
        ... on ThreatActorGroup { name }
        ... on ThreatActorIndividual { name }
        ... on Malware { name }
        ... on Campaign { name }
        ... on Vulnerability { name }
      } } }
    } }
  }
}
"""

_ATRIBUCION = {"Intrusion-Set": "Intrusion set", "Threat-Actor-Group": "Actor",
               "Threat-Actor-Individual": "Actor (individuo)", "Malware": "Malware",
               "Campaign": "Campaña"}


def configurado() -> bool:
    return os.environ.get("OPENCTI_ALERTAS", "0") == "1"


def _token() -> str:
    for var in ("SICDA_TOKEN_MONITOR", "SICDA_TOKEN_ANALISTA"):
        if os.environ.get(var):
            return os.environ[var]
    raise RuntimeError("falta SICDA_TOKEN_MONITOR (o SICDA_TOKEN_ANALISTA) para leer OpenCTI")


def informes_nuevos(desde: str) -> list[dict]:
    """Informes con confianza >= umbral creados después de `desde` (ISO 8601)."""
    url = os.environ.get("OPENCTI_URL", "http://localhost:8082").rstrip("/") + "/graphql"
    umbral = os.environ.get("OPENCTI_UMBRAL", "90")
    filtros = {"mode": "and", "filterGroups": [], "filters": [
        {"key": "confidence", "values": [umbral], "operator": "gte"},
        {"key": "created_at", "values": [desde], "operator": "gt"}]}
    r = requests.post(url, json={"query": _CONSULTA, "variables": {"filters": filtros, "first": 50}},
                      headers={"Authorization": f"Bearer {_token()}"}, timeout=60)
    r.raise_for_status()
    datos = r.json()
    if datos.get("errors"):
        raise RuntimeError(f"GraphQL: {datos['errors'][0].get('message')}")
    return [e["node"] for e in datos["data"]["reports"]["edges"]]


def resumir(rep: dict) -> dict:
    """Separa los objetos del informe en IoC, TTP, atribución y CVE."""
    iocs, ttps, atrib, cves = [], [], [], []
    for e in (rep.get("objects") or {}).get("edges", []):
        n = e.get("node") or {}
        tipo = n.get("entity_type", "")
        if tipo == "Indicator":
            iocs.append(f"{n.get('pattern') or n.get('name')} (score {n.get('x_opencti_score', '?')})")
        elif n.get("observable_value"):
            iocs.append(f"{tipo}: {n['observable_value']}")
        elif tipo == "Attack-Pattern":
            ttps.append(f"{n.get('x_mitre_id') or '—'} {n.get('name', '')}".strip())
        elif tipo in _ATRIBUCION:
            atrib.append(f"{_ATRIBUCION[tipo]}: {n.get('name')}")
        elif tipo == "Vulnerability":
            cves.append(n.get("name", ""))
    tlp = [m["definition"] for m in rep.get("objectMarking") or [] if "TLP" in (m.get("definition") or "")]
    refs = [x["node"]["url"] for x in (rep.get("externalReferences") or {}).get("edges", [])
            if x.get("node", {}).get("url")]
    base = os.environ.get("OPENCTI_URL_PUBLICA") or os.environ.get("OPENCTI_URL", "http://localhost:8082")
    return {"nombre": rep.get("name"), "confianza": rep.get("confidence"),
            "publicado": rep.get("published") or rep.get("created_at"),
            "descripcion": (rep.get("description") or "").strip(),
            "tlp": ", ".join(tlp) or "sin marcar", "iocs": iocs, "ttps": ttps,
            "atribucion": atrib, "cves": cves, "referencias": refs,
            "enlace": f"{base.rstrip('/')}/dashboard/analyses/reports/{rep.get('id')}"}
