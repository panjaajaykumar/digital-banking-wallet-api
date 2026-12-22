from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from pathlib import Path

path = Path("Digital Banking & Wallet Management API - Project Report.docx")
doc = Document(path)

# Keep each screenshot and its caption together on a clean, dedicated page.
paras = doc.paragraphs
for index, paragraph in enumerate(paras):
    if paragraph._p.xpath('.//w:drawing'):
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        paragraph.paragraph_format.keep_with_next = True
        paragraph.paragraph_format.space_before = Pt(6)
        paragraph.paragraph_format.space_after = Pt(5)
        if index > 0 and not paragraph._p.xpath('.//w:br[@w:type="page"]'):
            paragraph.paragraph_format.page_break_before = True
        for shape in paragraph._p.xpath('.//wp:inline'):
            ext = shape.xpath('./wp:extent')
            if ext:
                width = int(ext[0].get('cx'))
                height = int(ext[0].get('cy'))
                max_width = int(Inches(6.45))
                max_height = int(Inches(4.8))
                scale = min(1.0, max_width / width, max_height / height)
                ext[0].set('cx', str(int(width * scale)))
                ext[0].set('cy', str(int(height * scale)))

# Add a centered page number to each section footer.
for section in doc.sections:
    footer = section.footer
    footer.is_linked_to_previous = False
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.clear()
    p.add_run("Digital Banking & Wallet Management API  |  Page ")
    field = OxmlElement('w:fldSimple')
    field.set(qn('w:instr'), 'PAGE')
    p._p.append(field)
    for run in p.runs:
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(100, 100, 100)

doc.save(path)
print(f"Reformatted {path}")
