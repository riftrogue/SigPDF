import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { inspectionInput } from "./input";

test("the phone fixture's synthetic trust store cannot follow a local file", async () => {
  const { bytes, trustStore } = await inspectionInput(undefined, "trusted");
  expect(trustStore?.version).toBe("sample-only");
  const result = await verifyPdf(bytes, { password: "synthetic", trustStore });
  expect(result).toMatchObject({
    status: "inspected",
    signatures: [{
      integrity: "passed", trust: "trusted", validity: "indeterminate",
      algorithm: { scheme: "ECDSA", hash: "SHA-384" },
      chain: { status: "anchor-found", anchor: { id: "synthetic" } },
    }],
  });
  const file = new File([new Uint8Array(bytes)], "test.pdf");
  const { bytes: local, ...options } = await inspectionInput(file, "trusted");
  expect(options).toEqual({});
  expect(await verifyPdf(local, { password: "synthetic", ...options })).toMatchObject({
    signatures: [{
      integrity: "passed", trust: "indeterminate",
      chain: { status: "issuer-missing" }, trustStore: { version: "india-1" },
    }],
  });
});
