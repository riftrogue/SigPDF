import { expect, test } from "vitest";
import { maxPdfBytes, verifyPdf } from "@sigpdf/engine";
import { sampleBytes } from "./fixtures/sample";
import encrypted from "./fixtures/encrypted.txt?raw";

test.each([
  [false, "passed"],
  [true, "failed"],
] as const)("public API reports signed-byte results for tampered=%s", async (changed, integrity) => {
  const bytes = sampleBytes(changed);
  const original = bytes.slice();
  const result = await verifyPdf(bytes, { password: "synthetic" });
  expect(result).toMatchObject({
    status: "inspected",
    document: { validity: "invalid", invalidSignatureIndices: [0], unresolvedSignatureIndices: [0] },
    signatures: [{
      failures: changed ? ["integrity-failed", "certificate-untrusted"] : ["certificate-untrusted"],
      unresolved: ["revocation-unknown"], warnings: ["timestamp-absent"],
      integrity, validity: "invalid", trust: "untrusted", modifications: "no-later-bytes", coverage: "current-file",
      trustIssues: [{ code: "untrusted-root", certificateIndex: 0 }],
      signer: { commonName: "sigPDF synthetic test" },
      details: { trailingBytes: 0, contentsLength: 4096 },
    }],
  });
  expect(bytes).toEqual(original);
});

test("uses the original view even if the caller reuses its buffer", async () => {
  const view = Buffer.concat([Buffer.of(0), sampleBytes(false)]).subarray(1);
  const pending = verifyPdf(view, { password: "synthetic" });
  view.fill(0);
  expect(await pending).toMatchObject({ signatures: [{ integrity: "passed" }] });
});

test("keeps password errors and incomplete discovery distinct", async () => {
  const bytes = sampleBytes(false);
  expect(await verifyPdf(bytes)).toEqual({ status: "password-required" });
  expect(await verifyPdf(bytes, { password: "wrong" })).toEqual({ status: "incorrect-password" });
  expect(await verifyPdf(Buffer.from(encrypted, "base64"), { password: "synthetic" }))
    .toEqual({ status: "none-detected" });
  expect(await verifyPdf(new Uint8Array())).toEqual({ status: "open-failed" });
  expect(await verifyPdf(new Uint8Array(maxPdfBytes + 1))).toEqual({ status: "limit-exceeded" });
});

test.each([1, 8, 516, 8709])("a truncated encrypted sample of %i bytes cannot pass", async size => {
  const input = sampleBytes(false).slice(0, size);
  const copy = input.slice();
  const result = await verifyPdf(input, { password: "synthetic" });
  expect(input).toEqual(copy);
  if (result.status === "inspected") {
    expect(result.signatures.every(item => item.integrity !== "passed")).toBe(true);
  } else {
    expect(["open-failed", "discovery-failed", "none-detected"]).toContain(result.status);
  }
});
