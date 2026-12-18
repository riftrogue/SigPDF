import { X509Certificate } from "node:crypto";
import { expect, test } from "vitest";
import { BitString, Constructed, Enumerated, GeneralizedTime, Integer, OctetString, Primitive } from "asn1js";
import {
  AuthorityKeyIdentifier, BasicOCSPResponse, CertificateRevocationList, CertID, Extension,
  Extensions, OCSPResponse, OtherRevocationInfoFormat, ResponseBytes, ResponseData,
  RevokedCertificate, SingleResponse, Time, type Certificate,
} from "pkijs";
import { verifyPdf } from "@sigpdf/engine";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const keyIdentifier = new OctetString({ valueHex: new Uint8Array(20).fill(7) });
const extension = (extnID: string, extnValue: ArrayBuffer) => new Extension({ extnID, extnValue });

async function evidence(source: string, mode: string, issuer: Certificate, subject: Certificate, key: CryptoKeyPair) {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const start = new Date(now - (mode === "old" ? 9 * 86400000 : 60000));
  const end = new Date(now + (mode === "expired" ? -10000 : 60000));
  const signingKey = mode === "forged" ? await ecKeys() : key;
  if (source === "crl") {
    const crl = new CertificateRevocationList({
      version: 1, issuer: issuer.subject, thisUpdate: new Time({ value: start }),
      nextUpdate: new Time({ value: end }),
      crlExtensions: new Extensions({ extensions: [
        extension("2.5.29.20", new Integer({ value: 5 }).toBER(false)),
        extension("2.5.29.35", new AuthorityKeyIdentifier({
          keyIdentifier: mode === "other-key" ? new OctetString({ valueHex: new Uint8Array(20) }) : keyIdentifier,
        }).toSchema().toBER(false)),
      ] }),
    });
    if (mode === "revoked") crl.revokedCertificates = [new RevokedCertificate({
      userCertificate: subject.serialNumber, revocationDate: new Time({ value: start }),
    })];
    if (mode === "no-next") delete crl.nextUpdate;
    await crl.sign(signingKey.privateKey, "SHA-256");
    return crl;
  }
  const certID = new CertID();
  await certID.createForCertificate(subject, { issuerCertificate: issuer, hashAlgorithm: "SHA-256" });
  if (mode === "unrelated") certID.serialNumber = new Integer({ value: 1234 });
  const certStatus = mode === "revoked" ? new Constructed({
    idBlock: { tagClass: 3, tagNumber: 1 }, value: [new GeneralizedTime({ valueDate: start })],
  }) : new Primitive({ idBlock: { tagClass: 3, tagNumber: mode === "unknown" ? 2 : 0 } });
  const basic = new BasicOCSPResponse({ tbsResponseData: new ResponseData({
    responderID: issuer.subject, producedAt: start,
    responses: [new SingleResponse({ certID, certStatus, thisUpdate: start, nextUpdate: end })],
  }) });
  if (mode === "no-next") delete basic.tbsResponseData.responses[0]!.nextUpdate;
  await basic.sign(signingKey.privateKey, "SHA-256");
  const response = new OCSPResponse({
    responseStatus: new Enumerated({ value: 0 }),
    responseBytes: new ResponseBytes({
      responseType: "1.3.6.1.5.5.7.48.1.1",
      response: new OctetString({ valueHex: mode === "malformed" ? new Uint8Array([1, 2]) : basic.toSchema().toBER(false) }),
    }),
  });
  return new OtherRevocationInfoFormat({ otherRevInfoFormat: "1.3.6.1.5.5.7.16.2", otherRevInfo: response.toSchema() });
}

async function inspect(source: string, mode: string) {
  const rootKey = await ecKeys();
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  root.extensions!.push(extension("2.5.29.14", keyIdentifier.toBER(false)));
  if (mode === "key-usage") {
    root.extensions!.push(extension("2.5.29.15", new BitString({ valueHex: new Uint8Array([4]), unusedBits: 2 }).toBER(false)));
  }
  await root.sign(rootKey.privateKey, "SHA-256");
  const nested = mode === "partial" || mode === "complete";
  const issuerKey = nested ? await ecKeys() : rootKey;
  const issuer = nested ? await issue(2, "CA", issuerKey, "Root", rootKey) : root;
  const key = await ecKeys();
  const leaf = await issue(3, "Signer", key, nested ? "CA" : "Root", issuerKey, false);
  const pdf = await signedSample(leaf, key, nested ? [leaf, issuer] : [leaf], true, undefined, async (_, cms) => {
    if (mode === "missing") return;
    cms.crls = [await evidence(source, mode, issuer, leaf, issuerKey)];
    if (mode === "conflict") cms.crls.push(await evidence("crl", "revoked", issuer, leaf, issuerKey));
    if (mode === "complete") cms.crls.push(await evidence("crl", "good", root, issuer, rootKey));
  });
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const result = await verifyPdf(pdf, {
    password: "synthetic", trustStore: mode === "disabled" ? null :
      { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] },
  });
  if (result.status !== "inspected") throw new Error(result.status);
  expect(result.signatures[0]?.integrity).toBe("passed");
  return result.signatures[0]!;
}

for (const source of ["ocsp", "crl"]) {
  test.each([
    ["good", "good", "good"], ["revoked", "revoked", "revoked"],
    ["no-next", "stale", "unknown"], ["key-usage", "unverified", "unknown"],
    ["expired", "stale", "unknown"], ["old", "stale", "unknown"], ["forged", "unverified", "unknown"],
  ])(source + " %s", async (mode, status, revocation) => {
    expect(await inspect(source, mode)).toMatchObject({
      trust: "trusted", revocation, validity: revocation === "revoked" ? "invalid" : "indeterminate",
      revocationChecks: [{ certificateIndex: 0, source, status }],
    });
  });
}

test.each([
  ["conflict", "revoked", "checked"], ["partial", "unknown", "incomplete"],
  ["complete", "good", "checked"], ["missing", "unknown", "missing"],
  ["disabled", "unknown", "path-unresolved"], ["unrelated", "unknown", "incomplete"],
  ["unknown", "unknown", "incomplete"],
])("aggregates %s evidence conservatively", async (mode, revocation, revocationReason) => {
  expect(await inspect("ocsp", mode)).toMatchObject({ revocation, revocationReason });
});

test("a different CRL authority key cannot establish status", async () => {
  expect(await inspect("crl", "other-key")).toMatchObject({
    revocation: "unknown", revocationChecks: [{ status: "unrelated" }],
  });
});

test("malformed OCSP payloads leave PDF integrity independent", async () => {
  expect(await inspect("ocsp", "malformed")).toMatchObject({
    integrity: "passed", revocation: "unknown", revocationChecks: [{ status: "unverified" }],
  });
});
