import { X509Certificate } from "node:crypto";
import { expect, test, vi } from "vitest";
import { verifyPdf, type VerificationPolicy } from "@sigpdf/engine";
import { Integer, ObjectIdentifier, OctetString, Sequence, UTCTime } from "asn1js";
import {
  AuthorityKeyIdentifier, CertificateRevocationList, Extensions, RevokedCertificate, Time,
  AlgorithmIdentifier, Attribute, ContentInfo, EncapsulatedContentInfo, Extension, ExtKeyUsage,
  IssuerAndSerialNumber, MessageImprint, SignedAndUnsignedAttributes, SignedData, SignerInfo, TSTInfo,
} from "pkijs";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const time = "2025-06-01T12:00:00.000Z";
const type = "1.2.840.113549.1.9.16.1.4";

const policy = "1.2.3.4";
const keyIdentifier = new OctetString({ valueHex: new Uint8Array(20).fill(9) });

async function sample(mode = "", historical = false, selection: VerificationPolicy = "current-time") {
  const rootKey = await ecKeys();
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  root.extensions!.push(new Extension({ extnID: "2.5.29.14", extnValue: keyIdentifier.toBER(false) }));
  await root.sign(rootKey.privateKey, "SHA-256");

  async function list(current: boolean, revoke?: number) {
    const start = new Time({ value: new Date(current ? "2026-06-01T11:00:00Z" : "2025-06-01T11:00:00Z") });
    const crl = new CertificateRevocationList({
      version: 1, issuer: root.subject, thisUpdate: start,
      nextUpdate: new Time({ value: new Date(start.value.getTime() + 86400000) }),
      crlExtensions: new Extensions({ extensions: [
        new Extension({ extnID: "2.5.29.20", extnValue: new Integer({ value: current ? 2 : 1 }).toBER(false) }),
        new Extension({ extnID: "2.5.29.35", extnValue: new AuthorityKeyIdentifier({ keyIdentifier }).toSchema().toBER(false) }),
      ] }),
    });
    if (revoke) crl.revokedCertificates = [new RevokedCertificate({
      userCertificate: new Integer({ value: revoke }), revocationDate: start,
    })];
    await crl.sign(rootKey.privateKey, "SHA-256");
    return crl;
  }

  const key = await ecKeys();
  const leaf = await issue(2, "Signer", key, "Root", rootKey, false);
  if (mode === "expired-signer") leaf.notAfter.value = new Date("2025-12-01T00:00:00Z");
  if (mode === "later-signer") leaf.notBefore.value = new Date("2025-07-01T00:00:00Z");
  await leaf.sign(rootKey.privateKey, "SHA-256");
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
  const pdf = await signedSample(leaf, key, [leaf], true, undefined, async (signer, outer) => {
    if (mode === "self-asserted") {
      signer.signedAttrs!.attributes.push(new Attribute({
        type: "1.2.840.113549.1.9.5", values: [new UTCTime({ valueDate: new Date(time) })],
      }));
      await outer.sign(key.privateKey, 0, "SHA-256");
      return;
    }
    const signature = signer.signature.valueBlock.valueHexView.slice();
    if (mode === "imprint") signature[0] ^= 1;
    const info = new TSTInfo({
      version: 1, policy, serialNumber: new Integer({ value: 1 }),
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
    if (historical) {
      token.crls = [];
      if (mode !== "missing-then") token.crls.push(await list(false, mode === "revoked-then" ? 3 : undefined));
      if (mode !== "missing-now") token.crls.push(await list(true, mode === "revoked-now" ? 3 : undefined));
      if (mode !== "missing-signer") outer.crls = [await list(false, mode === "revoked-signer" ? 2 : undefined)];
    }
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
  if (mode === "tampered") {
    const width = pdf.indexOf("200 200");
    expect(width).toBeGreaterThan(0);
    pdf.write("201", width, "ascii");
  }
  const result = await verifyPdf(pdf, {
    policy: selection,
    ...(historical && mode !== "default-policy" && { timestampPolicyOids: [mode === "wrong-policy" ? "1.2.3.5" : policy] }),
    password: "synthetic", trustStore: store, ...(mode !== "no-store" && { timestampTrustStore: store }),
  });
  if (result.status !== "inspected") throw new Error(result.status);
  if (!historical) expect(result.signatures[0]).toMatchObject({ integrity: "passed", trust: "trusted", validity: "indeterminate" });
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

async function history(mode: string, selection: VerificationPolicy = "current-time") {
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime(new Date("2026-06-01T12:00:00Z"));
    return await sample(mode, true, selection);
  } finally {
    vi.useRealTimers();
  }
}

test("a certificate that expired after a trusted timestamp retains separate current and past results", async () => {
  expect(await history("expired-signer")).toMatchObject({
    integrity: "passed", validity: "invalid", trust: "untrusted", trustIssues: [{ code: "expired" }],
    timestamp: "trusted", timestampEvidence: { policyAccepted: true, revocation: "good", currentRevocation: "good" },
    atTimestamp: { evaluatedAt: time, trust: "trusted", revocation: "good" },
    failures: ["certificate-untrusted"],
  });
});

test.each(["default-policy", "wrong-policy", "missing-then", "missing-now", "no-store"])(
  "requires both authority checks and explicit policy approval for %s", async mode => {
    const result = await history(mode);
    expect(result.timestamp).toBe("indeterminate");
    expect(result.atTimestamp).toBeUndefined();
  },
);

test.each(["revoked-then", "revoked-now"])("blocks a revoked timestamp authority for %s", async mode => {
  const result = await history(mode);
  expect(result).toMatchObject({ timestamp: "failed", integrity: "passed", trust: "trusted" });
  expect(result.atTimestamp).toBeUndefined();
});

test("a valid timestamp on a signature cannot rescue changed PDF bytes", async () => {
  const result = await history("tampered");
  expect(result).toMatchObject({ timestamp: "trusted", integrity: "failed", validity: "invalid" });
  expect(result.atTimestamp).toBeUndefined();
});

test("the signer certificate must have been active at token issuance", async () => {
  expect(await history("later-signer")).toMatchObject({
    trust: "trusted", atTimestamp: { trust: "untrusted", trustIssues: [{ code: "not-yet-valid" }] },
  });
});

test.each([["missing-signer", "unknown"], ["revoked-signer", "revoked"], ["present", "good"]])(
  "checks signer revocation independently for %s", async (mode, revocation) => {
    const result = await history(mode);
    expect(result).toMatchObject({
      timestamp: "trusted", validity: "indeterminate", revocation: "unknown",
      atTimestamp: { trust: "trusted", revocation },
    });
    expect(result.warnings).toContain("exact-signing-time-unknown");
  },
);

test("a signed CMS signingTime alone provides no independent time evidence", async () => {
  const result = await history("self-asserted");
  expect(result).toMatchObject({ integrity: "passed", timestamp: "absent" });
  expect(result.atTimestamp).toBeUndefined();
});

test.each([
  ["expired-signer", "valid"], ["missing-signer", "indeterminate"], ["revoked-signer", "invalid"],
])("historical policy selects the token instant for %s", async (mode, validity) => {
  expect(await history(mode, "historical")).toMatchObject({
    validity, policyTime: time, verificationPolicy: "historical", timestamp: "trusted",
    warnings: ["exact-signing-time-unknown"],
  });
});
