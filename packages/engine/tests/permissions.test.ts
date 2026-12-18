import { X509Certificate } from "node:crypto";
import { beforeAll, expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { issue, ecKeys, signedSample } from "./fixtures/chain";

let key: CryptoKeyPair;
beforeAll(async () => { key = await ecKeys(); });
const page = "/Type /Page /Parent 7 0 R /Contents 8 0 R /MediaBox [0 0 100 100] /Resources <<>> /Annots [4 0 R 6 0 R]";
const text = "/Type /Annot /Subtype /Widget /Rect [0 0 50 20] /FT /Tx /T (Name)";
const fill = { 6: text + " /V (Example)" };

function section(prefix: string, objects: Record<number, string>, prev?: number) {
  let data = prefix;
  let table = "xref\n" + (prev ? "" : "0 1\n0000000000 65535 f \n");
  for (const [id, body] of Object.entries(objects)) {
    table += `${id} 1\n${String(data.length).padStart(10, "0")} 00000 n \n`;
    if (id === "8") {
      data += `8 0 obj\n<< /Length ${body.length} >>\nstream\n${body}\nendstream\nendobj\n`;
      continue;
    }
    data += `${id} 0 obj\n<< ${body} >>\nendobj\n`;
  }
  const xref = data.length;
  data += table + `trailer\n<< /Size 9 /Root 1 0 R ${prev ? "/Prev " + prev : ""} >>\nstartxref\n${xref}\n%%EOF\n`;
  return { data, xref };
}

async function inspect(level: number, action = "", edits: Record<number, string> = fill) {
  const doc = `<< /TransformMethod /DocMDP /TransformParams << /P ${level} /V /1.2 >> >>`;
  const field = action ? `<< /TransformMethod /FieldMDP /Data 1 0 R /TransformParams << /Action /${action} >> >>` : "";
  const placeholder = "[0 1111111111 2222222222 3333333333]";
  const base = section("%PDF-1.7\n", {
    1: "/Type /Catalog /Pages 2 0 R /AcroForm << /SigFlags 3 /Fields [4 0 R 6 0 R] >> /Perms << /DocMDP 5 0 R >>",
    2: "/Type /Pages /Count 1 /Kids [7 0 R]",
    3: page,
    4: "/Type /Annot /Subtype /Widget /Rect [0 0 0 0] /FT /Sig /T (Certification) /V 5 0 R",
    5: `/Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Reference [${doc} ${field}] /ByteRange ${placeholder} /Contents <${"0".repeat(8192)}>`,
    6: text + " /V (Blank)",
    7: "/Type /Pages /Parent 2 0 R /Count 1 /Kids [3 0 R]",
    8: "q Q",
  });
  const start = base.data.indexOf("<", base.data.lastIndexOf("/Contents"));
  const end = start + 8194;
  const values = [start, end, base.data.length - end].map(n => String(n).padStart(10)).join(" ");
  const bytes = Buffer.from(base.data.replace(placeholder, `[0 ${values}]`));
  const rootKey = await ecKeys();
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  const cert = await issue(2, "Signer", key, "Root", rootKey, false);
  const signed = await signedSample(cert, key, [cert], true, bytes);
  const pdf = Buffer.from(section(signed.toString("ascii"), edits, base.xref).data);
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const result = await verifyPdf(pdf, {
    trustStore: { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] },
  });
  if (result.status !== "inspected") throw new Error(result.status);
  expect(result.signatures[0]).toMatchObject({ integrity: "passed", trust: "trusted", laterUpdates: 1 });
  return result.signatures[0]!;
}

test.each([
  [1, "", "prohibited"], [2, "", "permitted"], [3, "", "permitted"],
  [2, "All", "prohibited"], [2, "Include /Fields [(Name)]", "prohibited"],
  [2, "Exclude /Fields [(Name)]", "permitted"], [9, "", "indeterminate"],
  [2, "Include /Fields [(Missing)]", "indeterminate"],
] as const)("DocMDP %i with FieldMDP %s gives %s", async (level, action, decision) => {
  const result = await inspect(level, action);
  expect(result.modificationPermission).toBe(decision);
  expect(result.validity).toBe(decision === "prohibited" ? "invalid" : "indeterminate");
});

test("an allowed fill cannot conceal a changed page", async () => {
  expect(await inspect(3, "", { ...fill, 3: page + " /Rotate 90" })).toMatchObject({
    modificationPermission: "prohibited", validity: "invalid",
  });
});

test("an unrelated object edit keeps a fill inconclusive", async () => {
  expect((await inspect(2, "", { ...fill, 3: page + " /Tabs /R" })).modificationPermission)
    .toBe("indeterminate");
});

test("an appended catalog cannot remove the signed certification restrictions", async () => {
  const result = await inspect(1, "", { ...fill, 1: "/Type /Catalog /Pages 2 0 R /AcroForm << /SigFlags 3 /Fields [4 0 R 6 0 R] >>" });
  expect(result.policy?.docMDP).toBe(1);
  expect(result.modificationPermission).toBe("prohibited");
});

test("duplicate transform keys cannot override a signed restriction", async () => {
  const result = await inspect(2, "All /Action /Exclude /Fields [(Name)]");
  expect(result.modificationPermission).toBe("indeterminate");
});

test("duplicate value keys and embedded syntax cannot authorize an edit", async () => {
  const result = await inspect(2, "", { 6: text + " /V (Example) /V (Override)" });
  expect(result.modificationPermission).toBe("indeterminate");
});

test("a read-only flag change is outside the supported form-fill case", async () => {
  const result = await inspect(2, "", { 6: text + " /V (Example) /Ff 1" });
  expect(result.modificationPermission).toBe("indeterminate");
});

test("a page stream replacement remains opaque even alongside an allowed fill", async () => {
  const result = await inspect(2, "", { ...fill, 8: "q Q % endstream endobj /Rotate 90" });
  expect(result.changes).toEqual([
    { update: 1, objectRef: "6 0 R", kind: "field-value" },
    { update: 1, objectRef: "8 0 R", kind: "page-content" },
  ]);
  expect(result.modificationPermission).toBe("indeterminate");
});
