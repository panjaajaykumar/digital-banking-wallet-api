from pathlib import Path
from PIL import Image, ImageDraw
from docx import Document
from docx.oxml.ns import qn
import re

root = Path.cwd()
source = Path(r"C:\Users\panja\OneDrive\Pictures\Screenshots")
original = root / "Digital Banking & Wallet Management API - Panja Ajay kumar.docx"
output = root / "Digital Banking & Wallet Management API - Screenshots Unredacted.docx"
safe_dir = root / "docs" / "report_screenshots_visible"
safe_dir.mkdir(parents=True, exist_ok=True)
overview = {"112247", "112312", "112342", "112358"}
stamps = ["112247", "112312", "112342", "112358", "113648", "113856", "113936", "114242", "115034", "120051", "120116", "120428", "123342", "123536", "123844", "124611", "124641", "124822", "125518", "125608", "125917", "125953", "131030", "132033", "132442", "132511", "132629", "132645", "133930", "134350", "144905", "145039", "145204", "145319", "150211"]

safe_images = {}
for stamp in stamps:
    image = Image.open(source / f"Screenshot 2026-10-23 {stamp}.png").convert("RGB")
    path = safe_dir / f"{stamp}.jpg"
    image.save(path, "JPEG", quality=96, optimize=True)
    safe_images[stamp] = path.read_bytes()

doc = Document(original)
time_prefix = re.compile(r"^\d{2}:\d{2} — ")
for paragraph in doc.paragraphs:
    match = time_prefix.match(paragraph.text)
    if match and paragraph.runs:
        paragraph.runs[0].text = paragraph.runs[0].text[match.end():]
image_index = 0
for paragraph in doc.paragraphs:
    for blip in paragraph._p.xpath('.//a:blip'):
        if image_index >= len(stamps):
            break
        relationship_id = blip.get(qn('r:embed'))
        image_part = paragraph.part.related_parts[relationship_id]
        image_part._blob = safe_images[stamps[image_index]]
        image_index += 1

if image_index != len(stamps):
    raise RuntimeError(f"Expected {len(stamps)} screenshots, found {image_index}")
doc.save(output)
print(f"Created {output.name} with {image_index} original, unredacted screenshots.")
