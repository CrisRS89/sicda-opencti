import os
from fpdf import FPDF
from pycti import OpenCTIApiClient

from sicda_config import OPENCTI_URL, ORG_OBJETIVO, token, gemini_key, abuseipdb_key
print("[*] ========================================================")
print("[*] EXPORTADOR DE INFORMES TÉCNICOS SICDA A PDF PROFESIONAL")
print("[*] ========================================================\n")

opencti_url = OPENCTI_URL
token_analista = token("analista")

try:
    client = OpenCTIApiClient(opencti_url, token_analista)
    print("[+] Conectado a OpenCTI con éxito.")
except Exception as e:
    print(f"[-] Error de conexión: {e}"); exit(1)

# 1. Buscar los reportes creados por el analista
print("[*] Extrayendo listado de reportes del Grafo de Conocimiento...")
filtros_reportes = {
    "mode": "and", 
    "filters": [{"key": "name", "values": ["Informe Técnico SICDA"], "operator": "starts_with"}], 
    "filterGroups": []
}
reportes_grafo = client.report.list(filters=filtros_reportes)

if not reportes_grafo:
    print("[-] No se encontraron reportes con el formato SICDA para exportar.")
    exit(1)

print(f"[+] Se localizaron {len(reportes_grafo)} reportes listos para compilar a PDF.\n")

# Carpeta de salida para los PDFs
os.makedirs("reportes_oficiales_pdf", exist_ok=True)

# 2. Clase de diseño para el PDF institucional
class PDFReporte(FPDF):
    def header(self):
        # Encabezado formal
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 10, "SISTEMA INTEGRADO DE CIBERDEFENSA ACTIVA (SICDA) | EJÉRCITO ARGENTINO", ln=True, align="L")
        self.line(10, 16, 200, 16)
        self.ln(5)

    def footer(self):
        # Pie de página con numeración y confidencialidad
        self.set_y(-15)
        self.line(10, 280, 200, 280)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(150, 150, 150)
        self.cell(0, 10, "DOCUMENTO INFORMATIVO DE AUDITORÍA INTERNA - RESERVADO", align="L")
        self.set_x(-30)
        self.cell(0, 10, f"Página {self.page_no()}", align="R")

# 3. Ciclo de exportación
for idx, repo in enumerate(reportes_grafo):
    print(f"[>] Compilando PDF {idx+1:02d} ──► {repo['name']}")
    
    pdf = PDFReporte()
    pdf.add_page()
    
    # Título Principal
    pdf.set_font("Helvetica", "B", 18)
    pdf.set_text_color(20, 50, 20) # Tono verde oscuro institucional
    pdf.cell(0, 15, repo["name"], ln=True)
    pdf.ln(2)
    
    # Metadatos fijos
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(50, 50, 50)
    pdf.cell(40, 6, "Clasificación:", ln=False)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, "Threat Report (STIX 2.1)", ln=True)
    
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(40, 6, "Nivel de Confianza:", ln=False)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"{repo.get('confidence', 85)}% (Validado Autónomamente)", ln=True)
    
    pdf.set_font("Helvetica", "B", 10)
    pdf.cell(40, 6, "Fecha Publicación:", ln=False)
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, f"{repo.get('published', '2026-05-21')}", ln=True)
    pdf.ln(8)
    
    # Cuerpo del Informe Técnico (Descripción inyectada por la IA)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(0, 0, 0)
    pdf.cell(0, 8, "Cuerpo del Dictamen y Análisis de Inteligencia:", ln=True)
    pdf.ln(2)
    
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(30, 30, 30)
    
    # Limpieza básica del texto Markdown para evitar caracteres rotos en PDF básico
    cuerpo_texto = repo.get("description", "Sin descripción disponible.")
    cuerpo_texto = cuerpo_texto.replace("### ", "").replace("**", "")
    
    # Escribir el texto respetando los renglones y márgenes automáticos
    pdf.multi_cell(0, 6, cuerpo_texto)
    
    # Guardar archivo en disco de forma limpia
    nombre_archivo = f"reportes_oficiales_pdf/Caso_SICDA_{idx+1:02d}.pdf"
    pdf.output(nombre_archivo)

print(f"\n[+] PROCESO COMPLETADO: PDFs generados correctamente en la carpeta './reportes_oficiales_pdf'.")
