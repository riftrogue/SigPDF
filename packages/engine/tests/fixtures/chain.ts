import { Integer, Utf8String } from "asn1js";
import {
  AttributeTypeAndValue, BasicConstraints, Certificate, ContentInfo, EncapsulatedContentInfo,
  Extension, IssuerAndSerialNumber, SignedData, SignerInfo,
} from "pkijs";
import { sampleBytes } from "./sample";

export function keys(hash = "SHA-256") {
  return crypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash,
  }, false, ["sign", "verify"]);
}

export async function issue(
  serial: number, subject: string, subjectKey: CryptoKeyPair,
  issuer: string, issuerKey: CryptoKeyPair, ca = true,
) {
  const cert = new Certificate();
  cert.version = 2;
  cert.serialNumber = new Integer({ value: serial });
  const name = (value: string) => new AttributeTypeAndValue({
    type: "2.5.4.3", value: new Utf8String({ value }),
  });
  cert.subject.typesAndValues.push(name(subject));
  cert.issuer.typesAndValues.push(name(issuer));
  cert.notBefore.value = new Date("2025-01-01T00:00:00Z");
  cert.notAfter.value = new Date("2035-01-01T00:00:00Z");
  cert.extensions = [new Extension({
    extnID: "2.5.29.19", critical: true,
    extnValue: new BasicConstraints({ cA: ca }).toSchema().toBER(false),
  })];
  await cert.subjectPublicKeyInfo.importKey(subjectKey.publicKey);
  await cert.sign(issuerKey.privateKey, "SHA-256");
  return cert;
}

// Re-sign the existing synthetic PDF in its reserved slot without changing any offsets.
export async function signedSample(leaf: Certificate, key: CryptoKeyPair, certificates: Certificate[]) {
  const pdf = Buffer.from(sampleBytes(false));
  const start = pdf.indexOf("<", pdf.indexOf("/Contents"));
  const end = pdf.indexOf(">", start) + 1;
  if (start < 0 || end <= start) throw new Error("Missing synthetic signature slot");
  const signed = new Uint8Array(Buffer.concat([pdf.subarray(0, start), pdf.subarray(end)]));
  const cms = new SignedData({
    version: 1, certificates,
    encapContentInfo: new EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
    signerInfos: [new SignerInfo({
      version: 1,
      sid: new IssuerAndSerialNumber({ issuer: leaf.issuer, serialNumber: leaf.serialNumber }),
    })],
  });
  await cms.sign(key.privateKey, 0, "SHA-256", signed.buffer);
  const info = new ContentInfo({ contentType: "1.2.840.113549.1.7.2", content: cms.toSchema() });
  const hex = Buffer.from(info.toSchema().toBER(false)).toString("hex");
  const size = end - start - 2;
  if (hex.length > size) throw new Error("Synthetic CMS exceeds slot");
  pdf.write(hex.padEnd(size, "0"), start + 1, "ascii");
  return pdf;
}
