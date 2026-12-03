"""Vérifie, avec des outils indépendants de Sekuryse, que les fichiers protégés s'ouvrent
avec le bon mot de passe et PAS avec un mauvais."""
import sys, io, os
src, out = sys.argv[1], sys.argv[2]
PW = "Mot de passe é€ 123"
failures = []

def check(name, cond):
    print(("OK   " if cond else "ECHEC"), name)
    if not cond:
        failures.append(name)

# ---- PDF
from pypdf import PdfReader
for f, marker in [("exemple.pdf", "BONJOUR-PDF"), ("long.pdf", "PAGE-29")]:
    r = PdfReader(os.path.join(out, f))
    check(f + " : chiffré", r.is_encrypted)
    bad = PdfReader(os.path.join(out, f))
    check(f + " : refuse un mauvais mot de passe", bad.decrypt("mauvais") == 0)
    good = PdfReader(os.path.join(out, f))
    check(f + " : accepte le bon mot de passe", good.decrypt(PW) != 0)
    text = "".join(p.extract_text() or "" for p in good.pages)
    check(f + " : contenu lisible", marker in text)

# ---- Office
import msoffcrypto
def office_decrypt(path, pw):
    of = msoffcrypto.OfficeFile(open(path, "rb"))
    of.load_key(password=pw)
    buf = io.BytesIO(); of.decrypt(buf); buf.seek(0); return buf

import docx, openpyxl
from pptx import Presentation
for f, opener, marker in [
    ("exemple.docx", lambda b: " ".join(p.text for p in docx.Document(b).paragraphs), "BONJOUR-DOCX éàü"),
    ("exemple.xlsx", lambda b: str(openpyxl.load_workbook(b).active["A1"].value), "BONJOUR-XLSX"),
    ("exemple.pptx", lambda b: " ".join(s.text_frame.text for sl in Presentation(b).slides for s in sl.shapes if s.has_text_frame), "BONJOUR-PPTX"),
]:
    p = os.path.join(out, f)
    try:
        buf = office_decrypt(p, PW)
        check(f + " : s'ouvre avec le bon mot de passe", marker in opener(buf))
        # le document déchiffré doit être identique à l'original
        check(f + " : identique à l'original", buf.getvalue() == open(os.path.join(src, f), "rb").read())
    except Exception as e:
        check(f + f" : déchiffrement ({e})", False)
    try:
        office_decrypt(p, "mauvais"); check(f + " : refuse un mauvais mot de passe", False)
    except Exception:
        check(f + " : refuse un mauvais mot de passe", True)

sys.exit(1 if failures else 0)
