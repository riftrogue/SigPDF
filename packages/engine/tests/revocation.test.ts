import { X509Certificate } from "node:crypto";
import { expect, test, vi } from "vitest";
import { BitString, Constructed, Enumerated, GeneralizedTime, Integer, OctetString, Primitive, Sequence } from "asn1js";
import {
  CRLDistributionPoints, DistributionPoint, GeneralName, Attribute, AuthorityKeyIdentifier, BasicOCSPResponse, CertificateRevocationList, CertID, Extension,
  Extensions, ExtKeyUsage, OCSPResponse, OtherRevocationInfoFormat, ResponseBytes, ResponseData,
  RevokedCertificate, SingleResponse, Time, type Certificate,
} from "pkijs";
import { verifyPdf } from "@sigpdf/engine";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const keyIdentifier = new OctetString({ valueHex: new Uint8Array(20).fill(7) });
const intermediateId = new OctetString({ valueHex: new Uint8Array(20).fill(8) });
const extension = (extnID: string, extnValue: ArrayBuffer) => new Extension({ extnID, extnValue });

async function evidence(source: string, mode: string, issuer: Certificate, subject: Certificate, key: CryptoKeyPair, issuerId = keyIdentifier) {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const age = mode === "future" ? -30000 : mode === "old" ? 9 * 86400000 : mode === "boundary" ? 7 * 86400000 : 60000;
  const start = new Date(now - age);
  const end = new Date(now + (mode === "expired" ? -10000 : 60000));
  const signingKey = mode === "forged" ? await ecKeys() : key;
  if (source === "crl") {
    const crl = new CertificateRevocationList({
      version: 1, issuer: issuer.subject, thisUpdate: new Time({ value: start }),
      nextUpdate: new Time({ value: end }),
      crlExtensions: new Extensions({ extensions: [
        extension("2.5.29.20", new Integer({ value: 5 }).toBER(false)),
        extension("2.5.29.35", new AuthorityKeyIdentifier({
          keyIdentifier: mode === "other-key" ? new OctetString({ valueHex: new Uint8Array(20) }) :
            issuerId,
        }).toSchema().toBER(false)),
      ] }),
    });
    if (mode === "wrong-issuer") crl.issuer = subject.subject;
    if (mode === "partition" || mode === "delta") {
      crl.crlExtensions!.extensions.push(extension(mode === "partition" ? "2.5.29.28" : "2.5.29.27",
        mode === "partition" ? new Sequence().toBER(false) : new Integer({ value: 4 }).toBER(false)));
    }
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
  const delegated = mode.startsWith("delegate");
  const responderKey = delegated ? await ecKeys() : signingKey;
  const responder = delegated ? await issue(10, "Responder", responderKey, "Root", key, false) : issuer;
  if (delegated) {
    const purpose = mode === "delegate-wrong-purpose" ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.9";
    responder.extensions!.push(extension("2.5.29.37", new ExtKeyUsage({ keyPurposes: [purpose] }).toSchema().toBER(false)));
    if (mode !== "delegate-no-status") {
      responder.extensions!.push(extension("1.3.6.1.5.5.7.48.1.5", new Uint8Array([5, 0]).buffer));
    }
    if (mode === "delegate-expired") responder.notAfter.value = new Date(start.getTime() - 10000);
    await responder.sign((mode === "delegate-fake-ca" ? await ecKeys() : key).privateKey, "SHA-256");
  }
  const basic = new BasicOCSPResponse({ tbsResponseData: new ResponseData({
    responderID: responder.subject, producedAt: start,
    responses: [new SingleResponse({ certID, certStatus, thisUpdate: start, nextUpdate: end })],
  }) });
  if (mode === "no-next") delete basic.tbsResponseData.responses[0]!.nextUpdate;
  if (delegated) basic.certs = mode === "delegate-duplicate" ? [responder, responder] : [responder];
  await basic.sign((mode === "delegate-forged" ? key : responderKey).privateKey, "SHA-256");
  const response = new OCSPResponse({
    responseStatus: new Enumerated({ value: 0 }),
    responseBytes: new ResponseBytes({
      responseType: "1.3.6.1.5.5.7.48.1.1",
      response: new OctetString({ valueHex: mode === "malformed" ? new Uint8Array([1, 2]) : basic.toSchema().toBER(false) }),
    }),
  });
  return new OtherRevocationInfoFormat({ otherRevInfoFormat: "1.3.6.1.5.5.7.16.2", otherRevInfo: response.toSchema() });
}

async function inspect(source: string, mode: string, dss = false) {
  const rootKey = await ecKeys();
  const root = await issue(1, "Root", rootKey, "Root", rootKey);
  root.extensions!.push(extension("2.5.29.14", keyIdentifier.toBER(false)));
  if (mode === "key-usage") {
    root.extensions!.push(extension("2.5.29.15", new BitString({ valueHex: new Uint8Array([4]), unusedBits: 2 }).toBER(false)));
  }
  await root.sign(rootKey.privateKey, "SHA-256");
  const nested = mode === "partial" || mode === "complete" || mode === "root-only";
  const issuerKey = nested ? await ecKeys() : rootKey;
  const issuer = nested ? await issue(2, "CA", issuerKey, "Root", rootKey) : root;
  if (nested) {
    issuer.extensions!.push(extension("2.5.29.14", intermediateId.toBER(false)));
    await issuer.sign(rootKey.privateKey, "SHA-256");
  }
  const key = await ecKeys();
  const leaf = await issue(3, "Signer", key, nested ? "CA" : "Root", issuerKey, false);
  if (mode === "direct-point" || mode === "alternate-issuer") {
    const uri = new GeneralName({ type: 6, value: "https://invalid.invalid/list" });
    const point = new DistributionPoint({
      distributionPoint: [uri], ...(mode === "alternate-issuer" && { cRLIssuer: [uri] }),
    });
    const points = new CRLDistributionPoints({ distributionPoints: [point] });
    leaf.extensions!.push(extension("2.5.29.31", points.toSchema().toBER(false)));
    await leaf.sign(issuerKey.privateKey, "SHA-256");
  }
  const issuerCrls: Uint8Array[] = [];
  const pdf = dss ? await withDss(leaf, key, source, mode, root, rootKey) :
    await signedSample(leaf, key, nested ? [leaf, issuer] : [leaf], true, undefined, async (_, cms) => {
      if (mode === "missing") return;
      if (source === "local") {
        const list = await evidence("crl", mode, issuer, leaf, issuerKey, nested ? intermediateId : keyIdentifier);
        if (mode !== "root-only") issuerCrls.push(new Uint8Array(list.toSchema().toBER(false)));
        if (mode === "complete" || mode === "root-only") {
          const parent = await evidence("crl", "good", root, issuer, rootKey);
          issuerCrls.push(new Uint8Array(parent.toSchema().toBER(false)));
        }
        if (mode === "reuse") {
          const other = await evidence("crl", "expired", issuer, leaf, issuerKey);
          issuerCrls.push(new Uint8Array(other.toSchema().toBER(false)));
        }
        if (mode === "malformed") issuerCrls.push(Uint8Array.of(48, 12));
        if (mode === "conflict") cms.crls = [await evidence("crl", "revoked", issuer, leaf, issuerKey)];
        return;
      }
      if (source === "adobe") {
        const crl = await evidence("crl", mode, issuer, leaf, issuerKey);
        const archive = new Sequence({ value: [new Constructed({
          idBlock: { tagClass: 3, tagNumber: 0 }, value: [new Sequence({ value: [crl.toSchema()] })],
        })] });
        cms.signerInfos[0]!.signedAttrs!.attributes.push(new Attribute({
          type: "1.2.840.113583.1.1.8", values: [archive],
        }));
        await cms.sign(key.privateKey, 0, "SHA-256");
        return;
      }
      cms.crls = [await evidence(source, mode, issuer, leaf, issuerKey)];
      if (mode === "conflict") cms.crls.push(await evidence("crl", "revoked", issuer, leaf, issuerKey));
      if (mode === "complete") cms.crls.push(await evidence("crl", "good", root, issuer, rootKey));
    });
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const fingerprintSha256 = new X509Certificate(certificate).fingerprint256;
  const pending = verifyPdf(pdf, {
    issuerCrls,
    password: "synthetic", trustStore: mode === "disabled" ? null :
      { version: "test", anchors: [{ id: "root", certificate, fingerprintSha256 }] },
  });
  for (const list of issuerCrls) list.fill(0);
  const result = await pending;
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
      trust: "trusted", revocation, validity: revocation === "revoked" ? "invalid" : revocation === "good" ? "valid" : "indeterminate",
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

test.each([
  ["delegate", "good"], ["delegate-fake-ca", "unverified"], ["delegate-forged", "unverified"],
  ["delegate-wrong-purpose", "unverified"], ["delegate-no-status", "unsupported"],
  ["delegate-expired", "stale"], ["delegate-duplicate", "unverified"],
])("delegated OCSP %s", async (mode, status) => {
  expect(await inspect("ocsp", mode)).toMatchObject({
    revocation: status === "good" ? "good" : "unknown",
    revocationChecks: [{ origin: "cms", source: "ocsp", status }],
  });
});

// Keep binary DER outside the signed revision. Only the issuer can authorize it.
async function withDss(
  leaf: Certificate, key: CryptoKeyPair, source: string, mode: string, root: Certificate, rootKey: CryptoKeyPair,
) {
  const catalog = "/Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >>";
  const placeholder = "[0 1111111111 2222222222 3333333333]";
  function section(prefix: string, objects: Record<number, string>, prev?: number) {
    let data = prefix;
    let table = "xref\n" + (prev ? "" : "0 1\n0000000000 65535 f \n");
    for (const [id, value] of Object.entries(objects)) {
      table += `${id} 1\n${String(data.length).padStart(10, "0")} 00000 n \n`;
      data += `${id} 0 obj\n${value}\nendobj\n`;
    }
    const xref = data.length;
    data += table + `trailer\n<< /Size ${prev ? 8 : 6} /Root 1 0 R ${prev ? "/Prev " + prev : ""} >>\nstartxref\n${xref}\n%%EOF\n`;
    return { data, xref };
  }
  const base = section("%PDF-1.7\n", {
    1: `<< ${catalog} >>`,
    2: "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
    3: "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Resources <<>> /Annots [4 0 R] >>",
    4: "<< /Type /Annot /Subtype /Widget /Rect [0 0 0 0] /FT /Sig /T (Signer) /V 5 0 R >>",
    5: `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /ByteRange ${placeholder} /Contents <${"0".repeat(8192)}> >>`,
  });
  const start = base.data.indexOf("<", base.data.indexOf("/Contents"));
  const end = start + 8194;
  const range = [start, end, base.data.length - end].map(n => String(n).padStart(10)).join(" ");
  const input = Buffer.from(base.data.replace(placeholder, `[0 ${range}]`));
  const signed = await signedSample(leaf, key, [leaf], true, input, async (_, cms) => {
    if (mode === "mixed") cms.crls = [await evidence("ocsp", "good", root, leaf, rootKey)];
  });
  const item = await evidence(source, mode === "mixed" ? "revoked" : mode, root, leaf, rootKey);
  const schema = item instanceof CertificateRevocationList ? item.toSchema() : item.otherRevInfo;
  const payload = Buffer.from(schema.toBER(false)).toString("latin1") + (mode === "trailing" ? "X" : "");
  const update = section(signed.toString("latin1"), {
    1: `<< ${catalog} /DSS 6 0 R >>`,
    6: `<< /Type /DSS /${source === "ocsp" ? "OCSPs" : "CRLs"} [7 0 R] >>`,
    7: `<< /Length ${payload.length} ${mode === "filtered" ? "/Filter /FlateDecode" : ""} >>\nstream\n${payload}\nendstream`,
  }, base.xref);
  return Buffer.from(update.data, "latin1");
}

test.each([
  ["ocsp", "delegate", "good"], ["ocsp", "forged", "unknown"],
  ["crl", "revoked", "revoked"], ["crl", "good", "good"],
])("DSS %s %s", async (source, mode, revocation) => {
  expect(await inspect(source, mode, true)).toMatchObject({
    integrity: "passed", coverage: "earlier-revision", modificationPermission: "indeterminate",
    dssStatus: "extracted", revocation, revocationChecks: [{ origin: "dss", source }],
    validity: revocation === "revoked" ? "invalid" : "indeterminate",
  });
});

test.each(["filtered", "trailing"])("DSS rejects %s stream", async mode => {
  expect(await inspect("ocsp", mode, true)).toMatchObject({
    dssStatus: "partial", revocation: "unknown", revocationChecks: [],
  });
});

test("an authenticated DSS revocation overrides a good CMS response", async () => {
  expect(await inspect("crl", "mixed", true)).toMatchObject({
    integrity: "passed", revocation: "revoked", failures: ["certificate-revoked"],
    revocationChecks: [
      { origin: "cms", source: "ocsp", status: "good" },
      { origin: "dss", source: "crl", status: "revoked" },
    ],
  });
});

test.each([
  ["good", "good", "good"], ["revoked", "revoked", "revoked"],
  ["expired", "stale", "unknown"], ["forged", "unverified", "unknown"],
])("Adobe archive %s requires independent issuer evidence", async (mode, status, revocation) => {
  expect(await inspect("adobe", mode)).toMatchObject({
    integrity: "passed", trust: "trusted", adobeRevocation: "evaluated", revocation,
    validity: revocation === "revoked" ? "invalid" : revocation === "good" ? "valid" : "indeterminate",
    revocationChecks: [{ origin: "adobe", source: "crl", status }],
  });
});

test.each(["crl", "ocsp"])("%s freshness includes exactly seven days but no extra millisecond", async source => {
  // Evidence timestamps use whole seconds. Both nextUpdate values are still in the future.
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    const now = Date.UTC(2026, 11, 18);
    vi.setSystemTime(now);
    expect(await inspect(source, "boundary")).toMatchObject({
      revocation: "good", revocationChecks: [{ status: "good" }],
    });
    vi.setSystemTime(now + 1);
    expect(await inspect(source, "boundary")).toMatchObject({
      revocation: "unknown", revocationChecks: [{ status: "stale" }],
    });
  } finally {
    vi.useRealTimers();
  }
});

test("a trusted current path without status evidence or a timestamp stays unresolved", async () => {
  expect(await inspect("crl", "missing")).toMatchObject({
    integrity: "passed", trust: "trusted", coverage: "current-file", modifications: "no-later-bytes",
    revocation: "unknown", revocationReason: "missing", timestamp: "absent",
    validity: "indeterminate", failures: [], unresolved: ["revocation-unknown"], warnings: ["timestamp-absent"],
  });
});

test.each([
  ["good", "good", "good"], ["revoked", "revoked", "revoked"],
  ["old", "stale", "unknown"], ["forged", "unverified", "unknown"],
  ["other-key", "unrelated", "unknown"], ["key-usage", "unverified", "unknown"],
  ["wrong-issuer", "unrelated", "unknown"], ["direct-point", "good", "good"],
])("local CRL checks issuer, freshness and status for %s", async (mode, status, revocation) => {
  expect(await inspect("local", mode)).toMatchObject({
    trust: "trusted", revocation, validity: revocation === "revoked" ? "invalid" : revocation === "good" ? "valid" : "indeterminate",
    revocationChecks: [{ certificateIndex: 0, origin: "local", source: "crl", status }],
  });
});

test("local lists require a trusted path and coverage of every non-root certificate", async () => {
  expect(await inspect("local", "disabled")).toMatchObject({
    revocation: "unknown", revocationReason: "path-unresolved", revocationChecks: [],
  });
  expect(await inspect("local", "partial")).toMatchObject({ revocation: "unknown" });
  expect(await inspect("local", "root-only")).toMatchObject({
    revocation: "unknown", certificateRevocation: ["unknown", "good"], revocationChecks: [{ status: "unrelated" }, { status: "good" }],
  });
  expect(await inspect("local", "complete")).toMatchObject({
    revocation: "good", certificateRevocation: ["good", "good"], validity: "valid",
    pdfBinding: "confirmed", verificationPolicy: "current-time", warnings: ["timestamp-absent"],
  });
});

test("a good local list cannot hide malformed evidence or override embedded revocation", async () => {
  expect(await inspect("local", "malformed")).toMatchObject({
    revocation: "unknown", revocationChecks: [{ status: "good" }, { status: "unsupported" }],
  });
  expect(await inspect("local", "conflict")).toMatchObject({
    revocation: "revoked", validity: "invalid",
    revocationChecks: [{ origin: "cms", status: "revoked" }, { origin: "local", status: "good" }],
  });
});

test("rejects excessive local lists before opening the PDF", async () => {
  const max = new Uint8Array(512 * 1024);
  for (const issuerCrls of [Array(9).fill(Uint8Array.of(0)), [new Uint8Array(max.length + 1)],
    [max, max, Uint8Array.of(0)]]) {
    expect(await verifyPdf(new Uint8Array(), { issuerCrls })).toEqual({ status: "limit-exceeded" });
  }
});

test.each(["partition", "delta", "alternate-issuer"])("rejects %s CRLs outside direct complete scope", async mode => {
  expect(await inspect("local", mode)).toMatchObject({
    revocation: "unknown", revocationChecks: [{ status: "unsupported" }], validity: "indeterminate",
  });
});

test.each(["expired", "future"])("reports signed time reason for %s lists", async freshness => {
  expect(await inspect("local", freshness)).toMatchObject({
    revocation: "unknown", revocationChecks: [{ status: "stale", crl: { freshness } }],
  });
});

test("two signed lists with different contents and the same number block good", async () => {
  expect(await inspect("local", "reuse")).toMatchObject({
    revocation: "unknown", revocationReason: "crl-conflict", validity: "indeterminate",
  });
});
