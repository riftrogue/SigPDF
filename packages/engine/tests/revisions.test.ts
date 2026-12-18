import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { analyzeRevision } from "../src/pdf/revisions";
import { sampleBytes } from "./fixtures/sample";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

async function inspect(bytes: Uint8Array) {
  const original = new Uint8Array(bytes);
  const result = await verifyPdf(bytes, { password: "synthetic" });
  expect(new Uint8Array(bytes)).toEqual(original);
  if (result.status !== "inspected") throw new Error(result.status);
  return result.signatures;
}

// Append one traditional xref section, keeping the encryption dictionary and file ID.
function appendUpdate(base: Uint8Array, objects: Record<number, string>) {
  const prefix = Buffer.from(base).toString("latin1");
  const prev = /startxref\s+(\d+)\s+%%EOF\s*$/.exec(prefix)![1];
  const id = /\/ID (\[.*?\])/.exec(prefix)![1];
  let data = prefix;
  let xref = "xref\n";
  for (const [number, body] of Object.entries(objects)) {
    xref += `${number} 1\n${String(data.length).padStart(10, "0")} 00000 n \n`;
    data += `${number} 0 obj\n<< ${body} >>\nendobj\n`;
  }
  const size = Math.max(7, ...Object.keys(objects).map(Number)) + 1;
  const trailer = `trailer\n<< /Size ${size} /Root 3 0 R /Encrypt 7 0 R /ID ${id} /Prev ${prev} >>\n`;
  return Buffer.from(data + xref + trailer + `startxref\n${data.length}\n%%EOF\n`, "latin1");
}

const page = "/Type /Page /Parent 2 0 R /Resources <<>> /MediaBox [0 0 300 200]";

test("an unsigned page replacement leaves the earlier signature intact", async () => {
  const base = sampleBytes(false);
  const pdf = appendUpdate(base, { 4: page + " /Annots [6 0 R]" });
  const signatures = await inspect(pdf);
  expect(signatures).toMatchObject([{
    integrity: "passed", coverage: "earlier-revision", modifications: "incremental-update",
    laterUpdates: 1, modificationPermission: "indeterminate",
    changes: [{ update: 1, objectRef: "4 0 R", kind: "page-geometry" }],
    details: { trailingBytes: pdf.length - base.length },
  }]);
});

test("multiple incremental updates are counted separately", async () => {
  const first = appendUpdate(sampleBytes(false), { 4: page + " /Annots [6 0 R]" });
  const second = appendUpdate(first, { 4: page + " /Rotate 90 /Annots [6 0 R]" });
  expect(await inspect(second)).toMatchObject([{
    integrity: "passed", coverage: "earlier-revision", laterUpdates: 2,
    modificationPermission: "indeterminate",
  }]);
});

test("two genuine signatures cover different revisions of an encrypted PDF", async () => {
  const base = sampleBytes(false);
  const slot = "0".repeat(8192);
  const placeholder = "[0 1111111111 2222222222 3333333333]";
  const pdf = appendUpdate(base, {
    3: "/Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 8 0 R] /SigFlags 3 >>",
    4: page + " /Annots [6 0 R 8 0 R]",
    8: "/Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /V 9 0 R",
    9: `/Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange ${placeholder} /Contents <${slot}>`,
  });
  const start = pdf.indexOf("<" + slot);
  const end = start + slot.length + 2;
  const offsets = [start, end, pdf.length - end].map(n => String(n).padStart(10)).join(" ");
  pdf.write(`[0 ${offsets}]`, pdf.indexOf(placeholder), "ascii");
  const key = await ecKeys();
  const cert = await issue(10, "Second", key, "Second", key, false);
  const signed = await signedSample(cert, key, [cert], true, pdf);
  expect(signed.subarray(0, base.length).equals(base)).toBe(true);
  const results = await inspect(signed);
  expect(results).toHaveLength(2);
  expect(results).toEqual(expect.arrayContaining([
    expect.objectContaining({ integrity: "passed", coverage: "current-file", laterUpdates: 0 }),
    expect.objectContaining({ integrity: "passed", coverage: "earlier-revision", laterUpdates: 1 }),
  ]));

  // Only the second signature covers the appended page. Disable anchors to
  // isolate the digest failure from the two synthetic self-signed paths.
  const changed = Buffer.from(signed);
  const width = changed.indexOf("300 200", base.length);
  expect(width).toBeGreaterThan(base.length);
  changed.write("301", width, "ascii");
  const mixed = await verifyPdf(changed, { password: "synthetic", trustStore: null });
  if (mixed.status !== "inspected") throw new Error(mixed.status);
  const index = mixed.signatures.findIndex(s => s.coverage === "current-file");
  expect(mixed.signatures[index]?.failures).toEqual(["integrity-failed"]);
  expect(mixed.signatures[1 - index]).toMatchObject({
    coverage: "earlier-revision", integrity: "passed", validity: "indeterminate",
  });
  expect(mixed.document).toEqual({
    validity: "invalid", invalidSignatureIndices: [index], unresolvedSignatureIndices: [0, 1],
  });
});

test.each([" \r\n", "unexpected", "\n%%EOF\n"])("reports unaccounted trailing bytes %j", async tail => {
  const bytes = Buffer.concat([sampleBytes(false), Buffer.from(tail)]);
  expect(await inspect(bytes)).toMatchObject([{
    integrity: "passed", coverage: "partial", modifications: "trailing-data",
    modificationPermission: "indeterminate", details: { trailingBytes: tail.length },
  }]);
});

test("unsupported fields, missing parser evidence and invalid footers stay unresolved", () => {
  const bytes = sampleBytes(false);
  const item = {
    status: "extracted" as const, byteRange: [0, 516, 8710, 804] as [0, number, number, number],
    contents: new Uint8Array(), subFilter: null, laterUpdates: 0,
  };
  expect(analyzeRevision(bytes, { status: "unsupported" }).coverage).toBe("indeterminate");
  expect(analyzeRevision(bytes, { ...item, laterUpdates: null }).coverage).toBe("indeterminate");
  bytes[bytes.length - 2] = 0;
  expect(analyzeRevision(bytes, item).coverage).toBe("indeterminate");
});

// Add a signed restriction without touching encrypted strings or the file identifier.
async function certifiedSample() {
  let data = Buffer.from(sampleBytes(false)).toString("latin1")
    .replace("/Type /Catalog", "/Type /Catalog /Perms << /DocMDP 5 0 R >>")
    .replace("/Type /Sig\n", "/Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P 2 /V /1.2 >> >>]\n");
  let id = 0;
  data = data.replace(/\d{10} 00000 n/g, () =>
    String(data.indexOf(++id + " 0 obj")).padStart(10, "0") + " 00000 n");
  data = data.replace(/startxref\n\d+/, "startxref\n" + data.indexOf("xref\n"));
  const start = data.indexOf("<", data.indexOf("/Contents"));
  const end = start + 8194;
  const range = [start, end, data.length - end].map(n => String(n).padStart(10)).join(" ");
  data = data.replace(/\[ 0 +\d+ +\d+ +\d+ \]/, `[ 0 ${range} ]`);
  const key = await ecKeys();
  const cert = await issue(11, "Tester", key, "Tester", key, false);
  return signedSample(cert, key, [cert], true, Buffer.from(data, "latin1"));
}

test("restoring an encrypted page cannot hide a prohibited earlier change", async () => {
  const first = appendUpdate(await certifiedSample(), { 4: page + " /Annots [6 0 R]" });
  const restored = appendUpdate(first, { 4: page.replace("300", "200") + " /Annots [6 0 R]" });
  expect(await inspect(restored)).toMatchObject([{
    integrity: "passed", laterUpdates: 2, policy: { docMDP: 2 }, modificationPermission: "prohibited",
    changes: [
      { update: 1, objectRef: "4 0 R", kind: "page-geometry" },
      { update: 2, objectRef: "4 0 R", kind: "page-geometry" },
    ],
  }]);
});

test("equivalent page numbers and an unrelated encrypted edit cannot establish permission", async () => {
  const update = appendUpdate(await certifiedSample(), {
    4: page.replace("300", "200") + " /Rotate 360 /Annots [6 0 R] /Tabs /R",
  });
  expect(await inspect(update)).toMatchObject([{
    integrity: "passed", policy: { docMDP: 2 }, modificationPermission: "indeterminate",
    changes: [{ update: 1, objectRef: "4 0 R", kind: "other" }],
  }]);
});

test("histories beyond the comparison limit produce no partial permission result", async () => {
  let pdf = await certifiedSample();
  for (let i = 0; i < 9; i++) pdf = appendUpdate(pdf, { 4: page + " /Annots [6 0 R]" });
  const [result] = await inspect(pdf);
  expect(result).toMatchObject({ integrity: "passed", laterUpdates: 9, modificationPermission: "indeterminate" });
  expect(result?.changes).toBeUndefined();
});

test("two fields pointing to one signature cannot establish two independent signatures", async () => {
  const bytes = appendUpdate(sampleBytes(false), {
    3: "/Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R 8 0 R] /SigFlags 3 >>",
    8: "/Type /Annot /Subtype /Widget /FT /Sig /Rect [0 0 0 0] /V 5 0 R",
  });
  const signatures = await inspect(bytes);
  expect(signatures).toHaveLength(2);
  for (const signature of signatures) {
    expect(signature).toMatchObject({
      extraction: "unsupported", extractionIssue: "shared-contents",
      integrity: "unsupported", trust: "indeterminate", validity: "indeterminate",
    });
    expect(signature.signer).toBeUndefined();
  }
});
