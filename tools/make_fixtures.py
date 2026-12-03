"""Crée de petits fichiers d'exemple (PDF, Word, Excel, PowerPoint) pour les tests."""
import sys, os
out = sys.argv[1]
os.makedirs(out, exist_ok=True)

import docx
d = docx.Document(); d.add_paragraph("BONJOUR-DOCX éàü"); d.save(os.path.join(out, "exemple.docx"))

import openpyxl
wb = openpyxl.Workbook(); wb.active["A1"] = "BONJOUR-XLSX"; wb.save(os.path.join(out, "exemple.xlsx"))

from pptx import Presentation
p = Presentation(); s = p.slides.add_slide(p.slide_layouts[5]); s.shapes.title.text = "BONJOUR-PPTX"
p.save(os.path.join(out, "exemple.pptx"))

from reportlab.pdfgen import canvas
c = canvas.Canvas(os.path.join(out, "exemple.pdf")); c.drawString(72, 720, "BONJOUR-PDF"); c.showPage(); c.save()
# un deuxième PDF, plus gros (plusieurs pages) pour tester les flux
c = canvas.Canvas(os.path.join(out, "long.pdf"))
for i in range(30):
    c.drawString(72, 720, f"PAGE-{i} " + "lorem ipsum " * 40); c.showPage()
c.save()
print("fixtures ok")
