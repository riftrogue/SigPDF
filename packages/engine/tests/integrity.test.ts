import { fromBER, ObjectIdentifier, OctetString } from "asn1js";
import { Attribute, ContentInfo, SignedData } from "pkijs";
import { ecKeys, issue, signedSample } from "./fixtures/chain";
import { X509Certificate } from "node:crypto";
import { expect, test } from "vitest";
import { sampleBytes } from "./fixtures/sample";
import { verifyIntegrity } from "../src/cms/integrity";
import { openPdf } from "../src/pdf/openPdf";
import { discoverSignatures } from "../src/pdf/signatures";

async function candidate(bytes: Uint8Array) {
  const opened = await openPdf(bytes, "synthetic");
  if (opened.status !== "opened") throw new Error(opened.status);
  try {
    const result = await discoverSignatures(opened.document, bytes);
    if (result.status !== "candidates") throw new Error(result.status);
    const item = result.signatures[0]!;
    if (item.status !== "extracted") throw new Error(item.status);
    return item;
  } finally {
    await opened.close();
  }
}

test.each([false, true])("checks phone sample with tampering = %s", async tampered => {
  const bytes = sampleBytes(tampered);
  const original = bytes.slice();
  const result = await verifyIntegrity(bytes, await candidate(bytes));
  expect(result.integrity).toBe(tampered ? "failed" : "passed");
  expect(result.signer?.commonName).toBe("sigPDF synthetic test");
  expect(new X509Certificate(result.signer!.certificate).subject).toBe("CN=sigPDF synthetic test");
  expect(bytes).toEqual(original);
});

test("checks the second span and ignores bytes beyond the declared revision", async () => {
  const bytes = sampleBytes(false);
  const item = await candidate(bytes);
  const extended = new Uint8Array(bytes.length + 1);
  extended.set(bytes);
  expect((await verifyIntegrity(extended, item)).integrity).toBe("passed");
  bytes[bytes.length - 1] ^= 1;
  expect((await verifyIntegrity(bytes, item)).integrity).toBe("failed");
});

test("keeps unsupported formats, malformed data and bad ranges unresolved", async () => {
  const bytes = sampleBytes(false);
  const item = await candidate(bytes);
  expect((await verifyIntegrity(bytes, { ...item, subFilter: "unknown" })).integrity).toBe("unsupported");
  expect((await verifyIntegrity(bytes.slice(1), item)).integrity).toBe("indeterminate");
  item.contents[item.contents.length - 1] = 1;
  expect((await verifyIntegrity(bytes, item)).integrity).toBe("indeterminate");
  item.contents.fill(0);
  expect((await verifyIntegrity(bytes, item)).integrity).toBe("indeterminate");
});

test("checks CMS signed attributes and detects a changed digest", async () => {
  const { readFileSync } = await import("node:fs");
  const data = Buffer.from("synthetic signed bytes");
  const encoded = readFileSync(new URL("./fixtures/attributes.txt", import.meta.url), "ascii");
  const contents = new Uint8Array(Buffer.from(encoded, "base64"));
  const item = {
    status: "extracted" as const, laterUpdates: null,
    subFilter: "adbe.pkcs7.detached",
    byteRange: [0, 1, 2, data.length - 1] as [0, number, number, number],
    contents,
  };
  const bytes = Buffer.concat([data.subarray(0, 1), Buffer.alloc(1), data.subarray(1)]);
  expect((await verifyIntegrity(bytes, item)).integrity).toBe("passed");
  bytes[2] ^= 1;
  expect((await verifyIntegrity(bytes, item)).integrity).toBe("failed");
});

test("reports the CMS node budget without treating exhaustion as a bad signature", async () => {
  const bytes = sampleBytes(false);
  const item = await candidate(bytes);
  const contents = Buffer.from("30822000" + "0500".repeat(4096), "hex");
  expect(await verifyIntegrity(bytes, { ...item, contents })).toMatchObject({
    integrity: "indeterminate", cmsLimit: "node-count", timestamp: "unchecked",
  });
});

test("rejects an oversized CMS certificate set before signer selection", async () => {
  const bytes = sampleBytes(false);
  const item = await candidate(bytes);
  const info = new ContentInfo({ schema: fromBER(item.contents).result });
  const cms = new SignedData({ schema: info.content });
  cms.certificates = Array(17).fill(cms.certificates![0]);
  info.content = cms.toSchema();
  const contents = new Uint8Array(info.toSchema().toBER(false));
  const result = await verifyIntegrity(bytes, { ...item, contents });
  expect(result).toMatchObject({ integrity: "indeterminate", cmsLimit: "certificate-count", chain: { status: "not-built" } });
  expect(result.signer).toBeUndefined();
});

test.each(["embedded", "content-type", "message-digest"])(
  "rejects conflicting %s evidence in a signed detached container", async mode => {
    const key = await ecKeys();
    const leaf = await issue(7, "Test", key, "Test", key, false);
    const pdf = await signedSample(leaf, key, [leaf], true, undefined, async (signer, cms) => {
      if (mode === "embedded") {
        cms.encapContentInfo.eContent = new OctetString({ valueHex: Uint8Array.of(1, 2, 3) });
      } else {
        signer.signedAttrs!.attributes.push(mode === "content-type"
          ? new Attribute({ type: "1.2.840.113549.1.9.3", values: [new ObjectIdentifier({ value: "1.2.3" })] })
          : new Attribute({ type: "1.2.840.113549.1.9.4", values: [new OctetString({ valueHex: new Uint8Array(32) })] }));
      }
      await cms.sign(key.privateKey, 0, "SHA-256");
    });
    const result = await verifyIntegrity(pdf, await candidate(pdf));
    expect(result.integrity).toBe("unsupported");
    expect(result.signer).toBeUndefined();
  },
);
