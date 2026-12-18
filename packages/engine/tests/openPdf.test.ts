import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { openPdf } from "../src/pdf/openPdf";

const encoded = readFileSync(new URL("./fixtures/encrypted.txt", import.meta.url), "ascii");
const original = new Uint8Array(Buffer.from(encoded, "base64"));

test.each([
  [undefined, "password-required"],
  ["wrong", "incorrect-password"],
  ["synthetic", "opened"],
] as const)("opens an encrypted PDF with result %s → %s", async (password, status) => {
  const bytes = original.slice();
  const result = await openPdf(bytes, password);
  try {
    expect(result.status).toBe(status);
    if (result.status === "opened") expect(result.document.numPages).toBe(1);
  } finally {
    if (result.status === "opened") await result.close();
  }
  expect(bytes).toEqual(original);
});

test("rejects an empty document without requesting a password", async () => {
  expect(await openPdf(new Uint8Array())).toEqual({ status: "open-failed" });
});
