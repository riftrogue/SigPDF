"""Generate an unsigned, password-protected blank page with pypdf 7.4.1."""
from base64 import b64encode
from io import BytesIO
from pathlib import Path

from pypdf import PdfWriter

writer = PdfWriter()
writer.add_blank_page(width=100, height=100)
writer.encrypt("synthetic", owner_password="fixture-owner", algorithm="AES-128")
output = BytesIO()
writer.write(output)
Path(__file__).with_name("encrypted.txt").write_text(
    b64encode(output.getvalue()).decode("ascii") + "\n"
)
