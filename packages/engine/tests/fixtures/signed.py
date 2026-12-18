"""Create a synthetic encrypted form and fill its signature slot after encryption."""
from base64 import b64encode
from io import BytesIO
from pathlib import Path
from subprocess import run

from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject as Name, NumberObject, TextStringObject

writer = PdfWriter()
page = writer.add_blank_page(width=200, height=200)
slot = b"/" + b"X" * 8193
ranges = b"[ 0 1111111111 2222222222 3333333333 ]"
signature = writer._add_object(DictionaryObject({
    Name("/Type"): Name("/Sig"),
    Name("/Filter"): Name("/Adobe.PPKLite"),
    Name("/SubFilter"): Name("/adbe.pkcs7.detached"),
    Name("/ByteRange"): ArrayObject(NumberObject(n) for n in (0,1111111111,2222222222,3333333333)),
    Name("/Contents"): Name(slot.decode()),
}))
field = writer._add_object(DictionaryObject({
    Name("/Type"): Name("/Annot"), Name("/Subtype"): Name("/Widget"),
    Name("/FT"): Name("/Sig"), Name("/T"): TextStringObject("Test"),
    Name("/Rect"): ArrayObject([NumberObject(0)] * 4), Name("/V"): signature,
}))
page[Name("/Annots")] = ArrayObject([field])
writer.root_object[Name("/AcroForm")] = DictionaryObject({
    Name("/Fields"): ArrayObject([field]), Name("/SigFlags"): NumberObject(3),
})
writer.encrypt("synthetic", owner_password="fixture-owner", algorithm="AES-128")
output = BytesIO()
writer.write(output)
pdf = output.getvalue()
start = pdf.index(slot)
end = start + len(slot)
assert pdf.count(ranges) == 1
pdf = pdf.replace(ranges, f"[ 0 {start:10} {end:10} {len(pdf)-end:10} ]".encode())
cms = run(["node", str(Path(__file__).with_name("sign.cjs"))],
          input=pdf[:start] + pdf[end:], stdout=-1, check=True).stdout
assert len(cms) <= 4096
pdf = pdf[:start] + b"<" + cms.hex().encode().ljust(8192, b"0") + b">" + pdf[end:]
Path(__file__).with_name("signed.txt").write_text(b64encode(pdf).decode() + "\n")
