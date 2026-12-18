import { X509Certificate } from "node:crypto";
import { BitString, Null } from "asn1js";
import { BasicConstraints, ExtKeyUsage, Extension, type Certificate } from "pkijs";
import { afterEach, beforeAll, beforeEach, expect, test, vi } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { issue, keys, signedSample } from "./fixtures/chain";

let rootKey: CryptoKeyPair, caKey: CryptoKeyPair, leafKey: CryptoKeyPair;
beforeAll(async () => {
  [rootKey, caKey, leafKey] = await Promise.all([keys(), keys(), keys()]);
}, 30000);

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2030-04-01T00:00:00Z"));
});
afterEach(() => { vi.useRealTimers(); });

function extension(extnID: string, value: { toBER(): ArrayBuffer }, critical = true) {
  return new Extension({ extnID, critical, extnValue: value.toBER() });
}

function usage(flags: number) {
  return extension("2.5.29.15", new BitString({
    valueHex: Uint8Array.of(flags).buffer, unusedBits: Math.log2(flags & -flags),
  }));
}

function purpose(oid: string) {
  return extension("2.5.29.37", new ExtKeyUsage({ keyPurposes: [oid] }).toSchema(), false);
}

function limit(depth: number) {
  return extension("2.5.29.19", new BasicConstraints({ cA: true, pathLenConstraint: depth }).toSchema());
}

type Path = { leaf: Certificate; ca: Certificate; root: Certificate };

async function check(edit: (path: Path) => void, selfIssued = false) {
  const issuer = selfIssued ? "Root" : "CA";
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  const ca = await issue(2, issuer, caKey, "Root", rootKey);
  const leaf = await issue(3, "Signer", leafKey, issuer, caKey, false);
  edit({ leaf, ca, root });
  // Re-sign the changed fields so each failure is a policy decision on a linked path.
  await root.sign(rootKey.privateKey, "SHA-256");
  await ca.sign(rootKey.privateKey, "SHA-256");
  await leaf.sign(caKey.privateKey, "SHA-256");
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const pdf = await signedSample(leaf, leafKey, [leaf, ca]);
  const result = await verifyPdf(pdf, {
    password: "synthetic",
    trustStore: { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] },
  });
  if (result.status !== "inspected") throw new Error(result.status);
  const signature = result.signatures[0]!;
  expect(signature.integrity).toBe("passed");
  expect(signature.chain.status).toBe("anchor-found");
  expect(signature.evaluatedAt).toBe("2030-04-01T00:00:00.000Z");
  return signature;
}

test.each([0x80, 0x40])("accepts signing bit %i and inclusive validity boundaries", async flags => {
  const result = await check(({ leaf, ca }) => {
    leaf.notBefore.value = new Date();
    ca.notAfter.value = new Date();
    leaf.extensions!.push(usage(flags), purpose("1.3.6.1.5.5.7.3.36"));
    ca.extensions = [limit(0), usage(4)];
  });
  expect(result).toMatchObject({ trust: "trusted", trustIssues: [], validity: "indeterminate" });
});

const cases: [string, number, (path: Path) => void][] = [
  ["expired", 0, ({ leaf }) => { leaf.notAfter.value = new Date("2029-01-01"); }],
  ["not-yet-valid", 1, ({ ca }) => { ca.notBefore.value = new Date("2031-01-01"); }],
  ["expired", 2, ({ root }) => { root.notAfter.value = new Date("2029-01-01"); }],
  ["issuer-not-ca", 1, ({ ca }) => { ca.extensions = [usage(4)]; }],
  ["signer-is-ca", 0, ({ leaf }) => { leaf.extensions = [limit(0)]; }],
  ["key-usage", 0, ({ leaf }) => { leaf.extensions!.push(usage(0x20)); }],
  ["key-usage", 1, ({ ca }) => { ca.extensions!.push(usage(0x80)); }],
  ["extended-key-usage", 0, ({ leaf }) => { leaf.extensions!.push(purpose("1.3.6.1.5.5.7.3.1")); }],
  ["path-length", 2, ({ root }) => { root.extensions = [limit(0)]; }],
  ["duplicate-extension", 0, ({ leaf }) => { leaf.extensions!.push(usage(128), usage(64)); }],
  ["invalid-certificate", 0, ({ leaf }) => { leaf.extensions!.push(extension("2.5.29.15", new Null())); }],
];

test.each(cases)("reports %s at certificate %i", async (code, certificateIndex, edit) => {
  const result = await check(edit);
  expect(result).toMatchObject({ trust: "untrusted", validity: "invalid" });
  expect(result.trustIssues).toContainEqual(expect.objectContaining({ code, certificateIndex }));
});

test("self-issued rollover intermediates do not consume the path length", async () => {
  const result = await check(({ root }) => { root.extensions = [limit(0)]; }, true);
  expect(result.trust).toBe("trusted");
});

test("an unhandled critical extension prevents trust", async () => {
  const result = await check(({ ca }) => { ca.extensions!.push(extension("1.2.3.4", new Null())); });
  expect(result).toMatchObject({
    trust: "indeterminate", validity: "indeterminate",
    trustIssues: [{ code: "unsupported-extension", certificateIndex: 1, extensionOid: "1.2.3.4" }],
  });
});
