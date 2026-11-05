"""Pruebas offline del monitor dark/deep web (no usan red).

    cd sicda && python3 -m unittest test_monitor -v
"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

TMP = tempfile.mkdtemp()
os.environ.update(MONITOR_DB=f"{TMP}/m.db", MONITOR_EVIDENCIAS=f"{TMP}/ev",
                  NOTIF_CANAL="consola", OPENCTI_ALERTAS="0")
sys.path.insert(0, str(Path(__file__).parent))

import monitor_darkweb as md  # noqa: E402
import monitor_fuentes as mf  # noqa: E402
import monitor_opencti as mo  # noqa: E402

AHMIA = """<ol><li class="result">
<h4><a href="/search/redirect?search_term=mil.ar&redirect_url=http://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion/leak">
Ejército Argentino database leak 2026</a></h4>
<p>Dump completo de credenciales de ejercito.mil.ar en venta</p>
<cite>abcdef.onion</cite></li>
<li class="result"><h4><a href="/search/redirect?redirect_url=http://zzz.onion/">Recetas de cocina</a></h4>
<p>nada que ver</p></li></ol>"""

TELEGRAM = """<div class="tgme_widget_message_wrap"><div class="tgme_widget_message text_not_supported_wrap js-widget_message" data-post="canalfiltraciones/812">
<div class="tgme_widget_message_text js-message_text" dir="auto">🔥 Nueva filtración: base de datos del Ministerio de Defensa argentino, 40GB.<br/>Descarga: <a href="https://mega.nz/xyz">mega</a></div>
<time datetime="2026-11-05T10:00:00+00:00">10:00</time></div></div>
<div class="tgme_widget_message_wrap"><div class="tgme_widget_message js-widget_message" data-post="canalfiltraciones/813">
<div class="tgme_widget_message_text js-message_text" dir="auto">Hola a todos</div></div></div>"""

RSS = """<?xml version="1.0"?><rss><channel><item><title>Hackeo al Ejército Argentino: filtran datos</title>
<link>https://news.example/1</link><description>Un grupo hacktivista publicó la base de datos</description>
<pubDate>Wed, 05 Nov 2026 10:00:00 GMT</pubDate></item></channel></rss>"""

RANSOMWARE = [
    {"victim": "ejercito.mil.ar", "group": "lockbit3", "country": "AR", "activity": "Government",
     "url": "http://lockbitxyz.onion/post/1", "attackdate": "2026-11-04"},
    {"victim": "Panadería López", "group": "akira", "country": "AR", "activity": "Food",
     "url": "http://akira.onion/p"},
    {"victim": "Acme Corp", "group": "play", "country": "US", "activity": "Manufacturing", "url": "http://play.onion/a"},
]


class Parsers(unittest.TestCase):
    def test_ahmia(self):
        r = mf.parsear_ahmia(AHMIA, "mil.ar")
        self.assertEqual(len(r), 2)
        self.assertTrue(r[0].url.endswith(".onion/leak"))
        self.assertIn("credenciales", r[0].texto)

    def test_telegram(self):
        r = mf.parsear_telegram(TELEGRAM, "canalfiltraciones")
        self.assertEqual([h.url for h in r], ["https://t.me/canalfiltraciones/812", "https://t.me/canalfiltraciones/813"])
        self.assertEqual(r[0].extra["enlaces"], ["https://mega.nz/xyz"])

    def test_rss(self):
        self.assertEqual(mf.parsear_rss(RSS, "q")[0].url, "https://news.example/1")


class Puntaje(unittest.TestCase):
    def setUp(self):
        self.r = md.Reglas(json.loads(md.PALABRAS.read_text(encoding="utf-8")))

    def h(self, texto, fuente="ahmia", **extra):
        return mf.Hallazgo(fuente=fuente, titulo=texto, url="http://x", texto=texto, extra=extra)

    def test_entidad_y_amenaza_alerta(self):
        p, enc = self.r.evaluar(self.h("Filtración de la base de datos del Ejército Argentino"))
        self.assertGreaterEqual(p, md.UMBRAL)
        self.assertIn("ejercito argentino", enc["entidad_alta"])

    def test_solo_amenaza_no_alerta(self):
        p, _ = self.r.evaluar(self.h("ransomware leak database dump credentials stealer"))
        self.assertLess(p, md.UMBRAL)

    def test_bd_no_matchea_dentro_de_palabra(self):
        _, enc = self.r.evaluar(self.h("abdomen"))
        self.assertNotIn("bd", enc["amenaza"])

    def test_ransomware_ar_gobierno(self):
        p, _ = self.r.evaluar(self.h("víctima X", fuente="ransomware_live", pais="AR", sector="Government"))
        self.assertGreaterEqual(p, 85)

    def test_ransomware_ar_sector_comun_no_alerta(self):
        p, _ = self.r.evaluar(self.h("víctima: Panadería", fuente="ransomware_live", pais="AR", sector="Food"))
        self.assertLess(p, md.UMBRAL)


class Corrida(unittest.TestCase):
    def test_corrida_y_dedup(self):
        md.fuentes.RECOLECTORES = {
            "ahmia": lambda s, c: mf.parsear_ahmia(AHMIA, "q"),
            "telegram": lambda s, c: mf.parsear_telegram(TELEGRAM, "canalfiltraciones"),
            "ransomware_live": lambda s, c: [mf.Hallazgo(
                fuente="ransomware_live", titulo=f"[{v['group']}] {v['victim']}", url=v["url"],
                texto=f"víctima: {v['victim']} | país: {v['country']}",
                extra={"grupo": v["group"], "pais": v["country"], "sector": v["activity"]}) for v in RANSOMWARE],
            "noticias": lambda s, c: mf.parsear_rss(RSS, "q"),
            "caida": lambda s, c: (_ for _ in ()).throw(RuntimeError("timeout")),
        }
        out = io.StringIO()
        with redirect_stdout(out):
            md.corrida()
        txt = out.getvalue()
        if os.environ.get("VER_INFORME"):
            print(txt)
        self.assertIn("4 hallazgo(s) nuevo(s)", txt)          # ahmia, telegram, lockbit, noticia
        self.assertIn("[lockbit3] ejercito.mil.ar", txt)
        self.assertIn("https://t.me/canalfiltraciones/812", txt)
        self.assertNotIn("Panadería", txt)
        self.assertNotIn("Recetas", txt)
        self.assertIn("Fuentes con error: caida", txt)
        self.assertTrue(any(Path(TMP, "ev").rglob("*.json")))
        out2 = io.StringIO()
        with redirect_stdout(out2):
            md.corrida()
        self.assertIn("0 alertas", out2.getvalue())          # lo ya notificado no se repite


class OpenCTI(unittest.TestCase):
    def test_resumen_e_informe(self):
        rep = {"id": "abc", "name": "Campaña contra mil.ar", "confidence": 95, "published": "2026-11-05",
               "description": "Phishing dirigido", "created_at": "2026-11-05T10:00:00Z",
               "objectMarking": [{"definition": "TLP:AMBER"}],
               "externalReferences": {"edges": [{"node": {"url": "https://ref.example"}}]},
               "objects": {"edges": [
                   {"node": {"entity_type": "Indicator", "pattern": "[ipv4-addr:value = '203.0.113.7']", "x_opencti_score": 92}},
                   {"node": {"entity_type": "Attack-Pattern", "name": "Spearphishing Link", "x_mitre_id": "T1566.002"}},
                   {"node": {"entity_type": "Intrusion-Set", "name": "APT-C-36"}},
                   {"node": {"entity_type": "Malware", "name": "AsyncRAT"}}]}}
        txt = md.informe_opencti(mo.resumir(rep))
        for esperado in ("203.0.113.7", "T1566.002", "Intrusion set: APT-C-36", "Malware: AsyncRAT",
                         "TLP:AMBER", "/dashboard/analyses/reports/abc"):
            self.assertIn(esperado, txt)

    def test_partir_mensajes(self):
        partes = md.notificar._partir("linea\n" * 2000)
        self.assertGreater(len(partes), 1)
        self.assertTrue(all(len(p) <= md.notificar.LIMITE + 20 for p in partes))


if __name__ == "__main__":
    unittest.main()
