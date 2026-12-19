import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { readSection } from "../src/pdf/classic";
import { sampleBytes } from "./fixtures/sample";

const original = Buffer.from(sampleBytes(false));

async function checkMutation(bytes: Buffer, label: string, mustFail = false) {
  const before = Buffer.from(bytes);
  expect(bytes.equals(original), label).toBe(false);
  const result = await verifyPdf(bytes, { password: "synthetic" });
  expect(bytes.equals(before), label).toBe(true);
  if (mustFail) expect(result, label).toMatchObject({ status: "inspected", signatures: [{ integrity: "failed" }] });
  if (result.status !== "inspected") {
    expect(["discovery-failed", "open-failed", "none-detected", "limit-exceeded"], label).toContain(result.status);
    return;
  }
  expect(["invalid", "indeterminate", "unsupported"], label).toContain(result.document.validity);
  expect(result.signatures.length, label).toBeGreaterThan(0);
  for (const signature of result.signatures) {
    expect(signature.integrity, label).not.toBe("passed");
    expect(["invalid", "indeterminate", "unsupported"], label).toContain(signature.validity);
  }
}

test("reproducible bit flips across both signed spans never pass integrity", async () => {
  // Keep the encrypted hex strings well formed so the document still opens.
  for (const key of ["/Producer <", "/T <"]) {
    const offset = original.indexOf(key) + key.length;
    expect(offset).toBeGreaterThan(key.length);
    for (let i = 0; i < 64; i += 4) {
      const bytes = Buffer.from(original);
      const digit = parseInt(String.fromCharCode(bytes[offset + i]!), 16);
      bytes.write((digit ^ (1 << (i / 4 % 4))).toString(16), offset + i);
      await checkMutation(bytes, key + i, true);
    }
  }
}, 15000);

test("mutating range endpoints and the CMS envelope cannot yield a pass", async () => {
  const start = original.indexOf("/ByteRange");
  const end = original.indexOf("]", start);
  expect(start).toBeGreaterThan(0);
  for (let i = start; i < end; i++) {
    if (original[i]! < 48 || original[i]! > 57) continue;
    const bytes = Buffer.from(original);
    bytes[i] = original[i]! ^ 1;
    await checkMutation(bytes, "ByteRange " + i);
  }
  const slot = original.indexOf("/Contents <") + "/Contents <".length;
  for (const prefix of ["ff", "3084ffffffff", "3080".repeat(64) + "0000".repeat(64)]) {
    const bytes = Buffer.from(original);
    bytes.write(prefix, slot);
    await checkMutation(bytes, "CMS " + prefix.slice(0, 12));
  }
}, 15000);

function section(value: string) {
  const header = "%PDF-1.7\n";
  const body = header + "1 0 obj\n<< /Probe " + value + " >>\nendobj\n";
  const bytes = Buffer.from(body + "xref\n0 2\n0000000000 65535 f \n" +
    String(header.length).padStart(10, "0") + " 00000 n \ntrailer\n<< /Size 2 >>\nstartxref\n" + body.length + "\n%%EOF\n");
  return readSection(bytes, 0, bytes.length);
}

test("classic revision parser stops at depth and token limits", () => {
  const nested = (n: number) => "[".repeat(n) + "0" + "]".repeat(n);
  expect(section(nested(11)).objects.size).toBe(1);
  for (const depth of [12, 4096]) {
    expect(() => section(nested(depth))).toThrow("Unsupported PDF revision");
  }
  // One dictionary, one array and two trailer tokens leave 8188 values.
  expect(section("[" + "0 ".repeat(8188) + "]").objects.size).toBe(1);
  expect(() => section("[" + "0 ".repeat(8189) + "]")).toThrow("Unsupported PDF revision");
});

test("a signature field with only one byte span stays inconclusive", async () => {
  const bytes = Buffer.from(original);
  const key = bytes.indexOf("/ByteRange");
  const start = bytes.indexOf("[", key);
  const end = bytes.indexOf("]", start);
  expect(key).toBeGreaterThan(0);
  expect(end - start).toBeGreaterThan(7);
  bytes.write("[ 0 516 ]".padEnd(end - start + 1), start, "ascii");
  const result = await verifyPdf(bytes, { password: "synthetic" });
  // PDF.js currently omits this malformed field. An empty discovery is inconclusive.
  expect(result).toEqual({ status: "none-detected" });
});
