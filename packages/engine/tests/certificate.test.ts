import { X509Certificate } from "node:crypto";
import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { sampleBytes } from "./fixtures/sample";

async function inspect(tampered: boolean) {
  const result = await verifyPdf(sampleBytes(tampered), { password: "synthetic" });
  if (result.status !== "inspected") throw new Error(result.status);
  const signature = result.signatures[0]!;
  if (!signature.signer) throw new Error("Expected an embedded signer certificate");
  return { signature, signer: signature.signer };
}

test("exposes the embedded X.509 certificate and matches Node's independent parser", async () => {
  const { signer } = await inspect(false);
  const x509 = new X509Certificate(signer.certificate);
  const name = [{ oid: "2.5.4.3", value: "sigPDF synthetic test" }];
  expect(signer.subject).toEqual(name);
  expect(signer.issuer).toEqual(name);
  expect(signer.serialNumberHex).toBe(x509.serialNumber);
  expect(signer.notBefore).toBe(x509.validFromDate.toISOString());
  expect(signer.notAfter).toBe(x509.validToDate.toISOString());
  expect(signer.fingerprintSha256).toBe(x509.fingerprint256);
  expect(signer.publicKey).toEqual({
    algorithm: "RSA",
    oid: "1.2.840.113549.1.1.1",
    modulusBits: x509.publicKey.asymmetricKeyDetails!.modulusLength,
    exponentHex: "010001",
  });
  const pdf = Buffer.from(sampleBytes(false));
  expect(pdf.includes(x509.raw.toString("hex"))).toBe(true);
});

test("the same certificate can accompany different integrity outcomes without earning trust", async () => {
  const original = await inspect(false);
  const changed = await inspect(true);
  expect(changed.signer.fingerprintSha256).toBe(original.signer.fingerprintSha256);
  expect(original.signature).toMatchObject({ integrity: "passed", trust: "unchecked", validity: "indeterminate" });
  expect(changed.signature).toMatchObject({ integrity: "failed", trust: "unchecked", validity: "invalid" });
});

test("preserves repeated name attributes and large serials without inventing a common name", async () => {
  const { Certificate, AttributeTypeAndValue } = await import("pkijs");
  const { Utf8String, Integer } = await import("asn1js");
  const { inspectCertificate } = await import("../src/certificates/inspect");
  const { signer } = await inspect(false);
  const cert = Certificate.fromBER(signer.certificate);
  const unit = (value: string) => new AttributeTypeAndValue({
    type: "2.5.4.11", value: new Utf8String({ value }),
  });
  cert.subject.typesAndValues = [unit("First"), unit("Second")];
  cert.serialNumber = new Integer({ valueHex: Uint8Array.from([0, 255, 1, 2, 3, 4, 5, 6, 7]).buffer });
  // Synthetic metadata only. No certificate signature verification is attempted.
  const details = await inspectCertificate(cert, new Uint8Array(cert.toSchema(true).toBER(false)));
  expect(details.commonName).toBeNull();
  expect(details.subject.map(a => a.value)).toEqual(["First", "Second"]);
  expect(details.issuer[0]?.value).toBe("sigPDF synthetic test");
  expect(details.serialNumberHex).toBe("FF01020304050607");
});
