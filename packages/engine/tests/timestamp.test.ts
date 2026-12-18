import { X509Certificate } from "node:crypto";
import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { Integer, ObjectIdentifier, OctetString, Sequence } from "asn1js";
import {
  AlgorithmIdentifier, Attribute, ContentInfo, EncapsulatedContentInfo, Extension, ExtKeyUsage,
  IssuerAndSerialNumber, MessageImprint, SignedAndUnsignedAttributes, SignedData, SignerInfo, TSTInfo,
} from "pkijs";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const time = "2025-06-01T12:00:00.000Z";
const type = "1.2.840.113549.1.9.16.1.4";

async function sample(mode = "") {
  const rootKey = await ecKeys();
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  const key = await ecKeys();
  const leaf = await issue(2, "Signer", key, "Root", rootKey, false);
  const tsaKey = await ecKeys();
  const tsa = await issue(3, "TSA", tsaKey, "Root", rootKey, false);
  if (mode !== "missing-eku") {
    tsa.extensions!.push(new Extension({
      extnID: "2.5.29.37", critical: mode !== "noncritical",
      extnValue: new ExtKeyUsage({ keyPurposes: ["1.3.6.1.5.5.7.3.8"] }).toSchema().toBER(false),
    }));
  }
  if (mode === "too-early") tsa.notBefore.value = new Date("2025-07-01T00:00:00Z");
  await tsa.sign(rootKey.privateKey, "SHA-256");
  const hash = async (data: ArrayBuffer) =>
    new OctetString({ valueHex: await crypto.subtle.digest("SHA-256", data) });
  const pdf = await signedSample(leaf, key, [leaf], true, undefined, async signer => {
    const signature = signer.signature.valueBlock.valueHexView.slice();
    if (mode === "imprint") signature[0] ^= 1;
    const info = new TSTInfo({
      version: 1, policy: "1.2.3.4", serialNumber: new Integer({ value: 1 }),
      genTime: new Date(mode === "future" ? "2099-01-01T00:00:00Z" : time),
      messageImprint: new MessageImprint({
        hashAlgorithm: new AlgorithmIdentifier({ algorithmId: "2.16.840.1.101.3.4.2.1" }),
        hashedMessage: await hash(signature.buffer),
      }),
    }).toSchema().toBER(false);
    const pin = await hash((mode === "pin" ? leaf : tsa).toSchema().toBER(false));
    const wrap = (value: Sequence | OctetString) => new Sequence({ value: [value] });
    const token = new SignedData({
      version: 3, certificates: [tsa],
      encapContentInfo: new EncapsulatedContentInfo({ eContentType: type }),
      signerInfos: [new SignerInfo({
        version: 1, sid: new IssuerAndSerialNumber({ issuer: tsa.issuer, serialNumber: tsa.serialNumber }),
        signedAttrs: new SignedAndUnsignedAttributes({ type: 0, attributes: [
          new Attribute({ type: "1.2.840.113549.1.9.3", values: [new ObjectIdentifier({ value: type })] }),
          new Attribute({ type: "1.2.840.113549.1.9.4", values: [await hash(info)] }),
          new Attribute({ type: "1.2.840.113549.1.9.16.2.47", values: [wrap(wrap(wrap(pin)))] }),
        ] }),
      })],
    });
    token.encapContentInfo.eContent = new OctetString({ valueHex: info });
    await token.sign(tsaKey.privateKey, 0, "SHA-256");
    const sig = token.signerInfos[0]!.signature.valueBlock.valueHexView;
    if (mode === "signature") sig[sig.length - 1] ^= 1;
    const content = new ContentInfo({ contentType: "1.2.840.113549.1.7.2", content: token.toSchema() });
    const attr = new Attribute({ type: "1.2.840.113549.1.9.16.2.14", values: [content.toSchema()] });
    signer.unsignedAttrs = new SignedAndUnsignedAttributes({ type: 1, attributes: mode === "duplicate" ? [attr, attr] : [attr] });
  });
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const store = { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] };
  const result = await verifyPdf(pdf, {
    password: "synthetic", trustStore: store, ...(mode !== "no-store" && { timestampTrustStore: store }),
  });
  if (result.status !== "inspected") throw new Error(result.status);
  expect(result.signatures[0]).toMatchObject({ integrity: "passed", trust: "trusted", validity: "indeterminate" });
  return result.signatures[0]!;
}

test("a bound token has independent authority evidence at the claimed instant", async () => {
  expect(await sample()).toMatchObject({
    timestamp: "indeterminate", timestampEvidence: {
      tokenIntegrity: "passed", claimedTime: time, policyOid: "1.2.3.4", revocation: "unknown",
      authorityPath: { evaluatedAt: time, trust: "trusted" },
    },
  });
});

test("document roots do not implicitly authorize timestamps", async () => {
  expect((await sample("no-store")).timestampEvidence?.authorityPath.trust).toBe("indeterminate");
});

test.each(["missing-eku", "noncritical"])("rejects TSA purpose %s", async mode => {
  expect(await sample(mode)).toMatchObject({
    timestamp: "failed", timestampEvidence: { authorityPath: {
      trust: "untrusted", trustIssues: [{ code: "extended-key-usage" }],
    } },
  });
});

test.each([
  ["imprint", "failed"], ["signature", "failed"], ["pin", "failed"],
  ["duplicate", "unsupported"], ["future", "indeterminate"],
])("withholds signing-time evidence for %s", async (mode, status) => {
  const result = await sample(mode);
  expect(result.timestamp).toBe(status);
  expect(result.timestampEvidence).toBeUndefined();
});

test("checks authority validity at the claimed time independently of today's signer path", async () => {
  expect(await sample("too-early")).toMatchObject({
    timestamp: "failed", timestampEvidence: { authorityPath: {
      evaluatedAt: time, trust: "untrusted", trustIssues: [{ code: "not-yet-valid" }],
    } },
  });
});
