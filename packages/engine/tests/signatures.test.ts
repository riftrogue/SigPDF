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

test("shared slots remain ambiguous regardless of field order or revision endpoints", async () => {
  const bytes = Buffer.from("/Contents <ff> /Contents <aa> tail");
  const slots = [[0, 10, 14, 1], [0, 25, 29, 5], [0, 10, 14, 20], [0, 10, 14, 1]];
  const getSignatures = async () => slots.map(byteRange => ({ byteRange }));
  const rejected = { status: "unsupported", issue: "shared-contents" };
  expect(await discoverSignatures({ getSignatures }, bytes)).toMatchObject({
    status: "candidates", signatures: [rejected, { status: "extracted" }, rejected, rejected],
  });
});

test("a sparse range or unsafe endpoint cannot produce an extracted signature", async () => {
  const bytes = Buffer.from("/Contents <ff> tail");
  const ranges = [[0, 10, 14, 5], [0, 10, 14, Number.MAX_SAFE_INTEGER + 1], [0, 10, 14, 0]];
  delete ranges[0]![3];
  const getSignatures = async () => ranges.map(byteRange => ({ byteRange }));
  expect(await discoverSignatures({ getSignatures }, bytes)).toEqual({
    status: "candidates", signatures: ranges.map(() => ({ status: "unsupported" })),
  });
});

test("the cumulative signed-byte budget allows exactly 64 MiB and stops before hashing above it", async () => {
  const size = 2 * 1024 * 1024;
  const bytes = Buffer.alloc(size + 5);
  const fields = Array.from({ length: 32 }, (_, i) => {
    bytes.write("/Contents <ab>", i * 16);
    const start = i * 16 + 10;
    return { byteRange: [0, start, start + 4, size - start] };
  });
  const getSignatures = async () => fields;
  expect((await discoverSignatures({ getSignatures }, bytes)).status).toBe("candidates");
  fields[31]!.byteRange[3]!++;
  expect(await discoverSignatures({ getSignatures }, bytes)).toEqual({ status: "limit-exceeded" });
});

test("too many fields and parser exceptions cannot look like empty discovery", async () => {
  const bytes = new Uint8Array();
  expect(await discoverSignatures({ getSignatures: async () => Array(33).fill({}) }, bytes))
    .toEqual({ status: "limit-exceeded" });
  expect(await discoverSignatures({ getSignatures: async () => { throw new Error("failed"); } }, bytes))
    .toEqual({ status: "discovery-failed" });
});

test("malformed hex still consumes the allocation budget, which resets per discovery", async () => {
  const bytes = Buffer.from("/Contents <" + "00".repeat(256 * 1024 - 1) + "0Z> tail");
  const field = { byteRange: [0, 10, bytes.length - 5, 5] };
  const inspectSlots = (count: number) =>
    discoverSignatures({ getSignatures: async () => Array(count).fill(field) }, bytes);
  expect((await inspectSlots(16)).status).toBe("candidates");
  expect((await inspectSlots(17)).status).toBe("limit-exceeded");
  bytes[bytes.length - 7] = 48;
  expect(await inspectSlots(1)).toMatchObject({ signatures: [{ status: "extracted" }] });
});
