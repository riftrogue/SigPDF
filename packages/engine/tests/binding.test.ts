import { expect, test } from "vitest";
import { signatureBinding } from "../src/pdf/binding";
import { sampleBytes } from "./fixtures/sample";

const candidate: Extract<import("../src/pdf/signatures").Candidate, { status: "extracted" }> = {
  status: "extracted", subFilter: "adbe.pkcs7.detached", laterUpdates: 0,
  byteRange: [0, 516, 8710, 804], contents: new Uint8Array(4096),
};

test("only the unique field whose signature owns the exact gap can bind", () => {
  const bytes = sampleBytes(false);
  expect(signatureBinding(bytes, candidate, 1)).toBe("verified");
  expect(signatureBinding(bytes, candidate, 2)).toBe("candidate-count");
  expect(signatureBinding(bytes, { ...candidate, laterUpdates: 1 }, 1)).toBe("revision");
  expect(signatureBinding(bytes, { ...candidate, byteRange: [0, 517, 8710, 804] }, 1)).toBe("classic-structure");
});

test.each([
  ["/V 5 0 R", "/V 4 0 R", "signature-dictionary"],
  ["/FT /Sig", "/FT /Btn", "field"],
  ["/Fields [ 6 0 R ]", "/Fields [ 5 0 R ]", "field"],
  ["/Annots [ 6 0 R ]", "/Annots [ 5 0 R ]", "widget"],
  ["/Kids [ 4 0 R ]", "/Kids [ 6 0 R ]", "widget"],
  ["0000000000 65535 f", "0000000001 65535 f", "classic-structure"],
  ["9185", "9186", "classic-structure"],
  ["8710", "8711", "signature-dictionary"],
])("rejects inconsistent field or xref token %s", (from, to, reason) => {
  const bytes = Buffer.from(sampleBytes(false));
  const index = bytes.lastIndexOf(from);
  expect(index).toBeGreaterThan(0);
  bytes.write(to, index);
  expect(signatureBinding(bytes, candidate, 1)).toBe(reason);
});
