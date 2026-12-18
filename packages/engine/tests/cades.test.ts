import { X509Certificate } from "node:crypto";
import { Constructed, Integer, OctetString, Sequence } from "asn1js";
import { AlgorithmIdentifier, Attribute, SignedAndUnsignedAttributes } from "pkijs";
import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { ecKeys, issue, keys, signedSample } from "./fixtures/chain";
import { sampleBytes } from "./fixtures/sample";

const v2 = "1.2.840.113549.1.9.16.2.47";
const subFilter = "ETSI.CAdES.detached";

async function inspect(mode: string) {
  const input = Buffer.from(sampleBytes(false));
  const offset = input.indexOf("adbe.pkcs7.detached");
  expect(offset).toBeGreaterThan(0);
  // Same-length names preserve the fixture's byte ranges and encryption dictionary.
  input.write(subFilter, offset, "ascii");
  const issuer = await ecKeys();
  const root = await issue(1, "Root", issuer, "Root", issuer);
  const key = mode === "rsa" ? await keys() : await ecKeys();
  const leaf = await issue(2, "Document", key, "Root", issuer, false);
  const pdf = await signedSample(leaf, key, [leaf], mode !== "direct", input, async (signer, cms) => {
    if (mode === "direct" || mode === "missing") return;
    const hash = mode === "sha384" ? "SHA-384" : mode === "sha512" ? "SHA-512" : "SHA-256";
    const target = mode === "wrong-pin" ? root : leaf;
    const pin = new OctetString({ valueHex: await crypto.subtle.digest(hash, target.toSchema().toBER(false)) });
    const fields: (Sequence | OctetString)[] = [];
    if (hash !== "SHA-256" || mode === "unknown-hash") {
      fields.push(new AlgorithmIdentifier({
        algorithmId: mode === "unknown-hash" ? "1.2.3.4" : hash === "SHA-384" ? "2.16.840.1.101.3.4.2.2" : "2.16.840.1.101.3.4.2.3",
      }).toSchema());
    }
    fields.push(pin);
    if (mode.includes("issuer") || mode === "serial") {
      const name = mode === "wrong-issuer" ? leaf.subject : leaf.issuer;
      const dir = new Constructed({ idBlock: { tagClass: 3, tagNumber: 4 }, value: [name.toSchema()] });
      fields.push(new Sequence({ value: [
        new Sequence({ value: [dir] }), mode === "serial" ? new Integer({ value: 7 }) : leaf.serialNumber,
      ] }));
    }
    const id = new Sequence({ value: fields });
    const certs = new Sequence({ value: mode === "multiple" ? [id, id] : [id] });
    const attr = new Attribute({ type: v2, values: [new Sequence({ value: [certs] })] });
    if (mode === "unsigned") {
      signer.unsignedAttrs = new SignedAndUnsignedAttributes({ type: 1, attributes: [attr] });
      return;
    }
    signer.signedAttrs!.attributes.push(attr);
    if (mode === "duplicate") signer.signedAttrs!.attributes.push(attr);
    if (mode === "legacy") attr.type = "1.2.840.113549.1.9.16.2.12";
    await cms.sign(key.privateKey, 0, "SHA-256");
  });
  if (mode === "tampered") pdf.write("201", pdf.indexOf("200 200"), "ascii");
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const original = Buffer.from(pdf);
  const result = await verifyPdf(pdf, {
    password: "synthetic",
    trustStore: { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] },
  });
  expect(pdf.equals(original)).toBe(true);
  if (result.status !== "inspected") throw new Error(result.status);
  const signature = result.signatures[0]!;
  expect(signature.details?.subFilter).toBe(subFilter);
  return signature;
}

test.each(["default", "rsa", "sha384", "sha512", "issuer"])("verifies a detached CAdES signature with %s", async mode => {
  expect(await inspect(mode)).toMatchObject({
    certificateBinding: "matched", integrity: "passed", trust: "trusted", validity: "indeterminate",
    coverage: "current-file", timestamp: "absent", revocation: "unknown",
  });
});

test.each(["serial", "wrong-pin", "wrong-issuer"])("rejects a signed certificate mismatch for %s", async mode => {
  expect(await inspect(mode)).toMatchObject({
    certificateBinding: "mismatch", integrity: "failed", validity: "invalid", failures: ["certificate-binding-mismatch"],
  });
});

test.each(["direct", "missing", "unsigned", "duplicate", "multiple", "legacy", "unknown-hash"])(
  "cannot pass an unsupported CAdES reference for %s", async mode => {
    expect(await inspect(mode)).toMatchObject({
      certificateBinding: ["direct", "missing", "unsigned"].includes(mode) ? "missing" : "unsupported",
      integrity: "unsupported", validity: "indeterminate",
    });
  },
);

test("a matching certificate reference cannot conceal a changed PDF", async () => {
  expect(await inspect("tampered")).toMatchObject({
    certificateBinding: "matched", integrity: "failed", trust: "trusted", validity: "invalid", failures: ["integrity-failed"],
  });
});
