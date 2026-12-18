import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { openPdf } from "../src/pdf/openPdf";
import { discoverSignatures } from "../src/pdf/signatures";

async function inspect(name: string) {
  const encoded = readFileSync(new URL(`./fixtures/${name}.txt`, import.meta.url), "ascii");
  const bytes = new Uint8Array(Buffer.from(encoded, "base64"));
  const original = bytes.slice();
  const opened = await openPdf(bytes, "synthetic");
  if (opened.status !== "opened") throw new Error(opened.status);
  try {
    return await discoverSignatures(opened.document, bytes);
  } finally {
    await opened.close();
    expect(bytes).toEqual(original);
  }
}

test("extracts the original padded CMS from an encrypted signed PDF", async () => {
  const result = await inspect("signed");
  if (result.status !== "candidates") throw new Error(result.status);
  expect(result.signatures).toHaveLength(1);
  const signature = result.signatures[0]!;
  if (signature.status !== "extracted") throw new Error(signature.status);
  expect(signature.byteRange).toEqual([0, 516, 8710, 804]);
  expect(signature.subFilter).toBe("adbe.pkcs7.detached");
  expect(signature.contents).toHaveLength(4096);
  expect(Buffer.from(signature.contents.slice(4, 15)).toString("hex")).toBe("06092a864886f70d010702");
});

test("does not claim a PDF is unsigned when no signatures are detected", async () => {
  expect(await inspect("encrypted")).toEqual({ status: "none-detected" });
});

test("rejects overlapping, out-of-bounds, fractional and mismatched gaps", async () => {
  const bytes = new TextEncoder().encode("/Contents <ff> tail");
  const ranges = [[0, 10, 9, 2], [0, 10, 14, 8], [0, 10.5, 14, 5], [0, 9, 15, 4]];
  const getSignatures = async () => ranges.map(byteRange => ({ byteRange }));
  expect(await discoverSignatures({ getSignatures }, bytes)).toEqual({
    status: "candidates", signatures: ranges.map(() => ({ status: "unsupported" })),
  });
});

test("accepts larger padded slots without increasing the aggregate decoded budget", async () => {
  const size = 256 * 1024;
  const bytes = Buffer.from("/Contents <" + "00".repeat(size) + "> tail");
  const byteRange = [0, 10, bytes.length - 5, 5];
  const getSignatures = async () => [{ byteRange }];
  const found = await discoverSignatures({ getSignatures }, bytes);
  if (found.status !== "candidates") throw new Error(found.status);
  const candidate = found.signatures[0]!;
  if (candidate.status !== "extracted") throw new Error(candidate.status);
  expect(candidate.contents.length).toBe(size);
  expect(await discoverSignatures({ getSignatures: async () => Array(17).fill({ byteRange }) }, bytes))
    .toEqual({ status: "limit-exceeded" });
  const longer = Buffer.from("/Contents <" + "00".repeat(size + 1) + "> tail");
  expect(await discoverSignatures({
    getSignatures: async () => [{ byteRange: [0, 10, longer.length - 5, 5] }],
  }, longer)).toEqual({ status: "candidates", signatures: [{ status: "unsupported" }] });
});
