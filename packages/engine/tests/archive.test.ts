import { Constructed, fromBER, Integer, OctetString, Sequence } from "asn1js";
import { Attribute, AuthorityKeyIdentifier, CertificateRevocationList, ContentInfo, Extension, Extensions, RevokedCertificate, SignedData, Time, Certificate } from "pkijs";
import { beforeAll, expect, test } from "vitest";
import { adobeArchive, decodeCms, exactAttributes } from "../src/cms/archive";
import { verifyIntegrity } from "../src/cms/integrity";
import { prepareIssuerCrls, readArchiveCrl } from "../src/revocation/archive";
import { checkRevocation } from "../src/revocation/check";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const prefix = "/Contents ";
const gap = 128 * 1024;
const suffix = " synthetic tail";
const range: [0, number, number, number] = [0, prefix.length, prefix.length + gap + 2, suffix.length];
let bytes: Buffer;
let contents: Buffer;
let serial: number;
let root: Certificate;
let leaf: Certificate;
let listed: Certificate;
const inspectionTime = new Date("2026-01-02T00:00:00Z");

beforeAll(async () => {
  const key = await ecKeys();
  const issuer = await ecKeys();
  const cert = await issue(1, "Synthetic", key, "Issuer", issuer, false);
  leaf = cert;
  listed = await issue(11599, "Last", key, "Issuer", issuer, false);
  root = await issue(2, "Issuer", issuer, "Issuer", issuer);
  const keyIdentifier = new OctetString({ valueHex: new Uint8Array(20).fill(3) });
  root.extensions!.push(new Extension({ extnID: "2.5.29.14", extnValue: keyIdentifier.toBER(false) }));
  await root.sign(issuer.privateKey, "SHA-256");
  root = new Certificate({ schema: fromBER(root.toSchema().toBER(false)).result });
  const now = new Time({ value: new Date("2026-01-01T00:00:00Z") });
  const crl = new CertificateRevocationList({
    version: 1, issuer: cert.issuer, thisUpdate: now,
    nextUpdate: new Time({ value: new Date("2026-01-04T00:00:00Z") }),
    crlExtensions: new Extensions({ extensions: [
      new Extension({ extnID: "2.5.29.20", extnValue: new Integer({ value: 7 }).toBER(false) }),
      new Extension({ extnID: "2.5.29.35", extnValue: new AuthorityKeyIdentifier({ keyIdentifier }).toSchema().toBER(false) }),
    ] }),
    revokedCertificates: Array.from({ length: 1600 }, (_, i) => new RevokedCertificate({
      userCertificate: new Integer({ value: 10000 + i }), revocationDate: now,
    })),
  });
  await crl.sign(issuer.privateKey, "SHA-256");
  const archive = new Sequence({ value: [new Constructed({
    idBlock: { tagClass: 3, tagNumber: 0 }, value: [new Sequence({ value: [crl.toSchema()] })],
  })] });
  const input = Buffer.from(prefix + "<" + "0".repeat(gap) + ">" + suffix);
  bytes = await signedSample(cert, key, [cert], true, input, async (signer, cms) => {
    signer.signedAttrs!.attributes.push(new Attribute({ type: adobeArchive, values: [archive] }));
    await cms.sign(key.privateKey, 0, "SHA-256");
  });
  contents = Buffer.from(bytes.toString("ascii", range[1] + 1, range[2] - 1), "hex");
  serial = contents.indexOf(Buffer.from(new Integer({ value: 11000 }).toBER(false)), 10000);
  expect(serial).toBeGreaterThan(10000);
});

function inspect(slot: Buffer, pdf = bytes) {
  return verifyIntegrity(pdf, {
    status: "extracted", subFilter: "adbe.pkcs7.detached", laterUpdates: 0, byteRange: range, contents: slot,
  });
}

test("a large signed CRL archive stays authenticated without materializing its entries", async () => {
  const original = Buffer.from(contents);
  expect(fromBER(contents, { maxDepth: 32, maxNodes: 4096 }).offset).toBe(-1);
  expect(decodeCms(contents).attrs).toBeDefined();
  const result = await inspect(contents);
  expect(result).toMatchObject({ integrity: "passed", adobeRevocation: "unchecked" });
  expect(await checkRevocation(result.evidence, { status: "absent", entries: [] }, result.chain,
    "indeterminate", new Date(), result.adobeRevocation)).toMatchObject({
    revocation: "unknown", revocationReason: "incomplete",
  });
  expect(contents.equals(original)).toBe(true);
});

test("changing a serial in the opaque archive breaks the outer CMS signature", async () => {
  const copy = Buffer.from(contents);
  copy[serial + 3] ^= 1;
  expect(await inspect(copy)).toMatchObject({ integrity: "failed", adobeRevocation: "unchecked" });
});

test("checks the PDF spans and zero padding independently", async () => {
  const pdf = Buffer.from(bytes);
  pdf[pdf.length - 1] ^= 1;
  expect((await inspect(contents, pdf)).integrity).toBe("failed");
  const copy = Buffer.from(contents);
  copy[copy.length - 1] = 1;
  expect((await inspect(copy)).integrity).toBe("indeterminate");
});

test("unknown attribute OIDs cannot bypass the CMS parser limit", async () => {
  const copy = Buffer.from(contents);
  const oid = copy.indexOf(Buffer.from("06092a864886f72f010108", "hex"));
  expect(oid).toBeGreaterThan(0);
  copy[oid + 10] = 9;
  expect(decodeCms(copy).attrs).toBeUndefined();
  expect(await inspect(copy)).toMatchObject({ integrity: "indeterminate", cmsLimit: "node-count" });
});

test("the PKI.js signature input must match every original attribute byte after the SET tag", () => {
  const { decoded, attrs } = decodeCms(contents);
  const info = new ContentInfo({ schema: decoded.result });
  const signer = new SignedData({ schema: info.content }).signerInfos[0]!;
  expect(exactAttributes(signer, attrs!)).toBe(true);
  const encoded = new Uint8Array(signer.signedAttrs!.encodedValue);
  encoded[encoded.length - 1] ^= 1;
  expect(exactAttributes(signer, attrs!)).toBe(false);
});

test("malformed archive framing cannot select the opaque decoder", async () => {
  const copy = Buffer.from(contents);
  const oid = copy.indexOf(Buffer.from("06092a864886f72f010108", "hex"));
  expect(oid).toBeGreaterThan(0);
  copy[oid + 12] = 0x83;
  expect(decodeCms(copy).attrs).toBeUndefined();
  expect((await inspect(copy)).integrity).toBe("indeterminate");
});

test("scans all 1600 archived entries for absence and a final serial match", async () => {
  const result = await inspect(contents);
  const verify = readArchiveCrl(result.archiveCrls![0]!)!;
  expect(await verify(leaf, root, inspectionTime)).toBe("good");
  expect(await verify(listed, root, inspectionTime)).toBe("revoked");
});

test("the issuer signature covers even entries omitted from the metadata tree", async () => {
  const result = await inspect(contents);
  const crl = Buffer.from(result.archiveCrls![0]!);
  const index = crl.indexOf(Buffer.from(new Integer({ value: 11000 }).toBER(false)), 10000);
  expect(index).toBeGreaterThan(10000);
  crl[index + 3] ^= 1;
  expect(await readArchiveCrl(crl)!(listed, root, inspectionTime)).toBe("unverified");
});

test("the issuer-specific age limit includes its endpoint and never extends nextUpdate", async () => {
  const result = await inspect(contents);
  const verify = readArchiveCrl(result.archiveCrls![0]!)!;
  expect(await verify(leaf, root, inspectionTime, 24)).toBe("good");
  expect(await verify(leaf, root, new Date(+inspectionTime + 1), 24)).toBe("stale");
  expect(await verify(leaf, root, new Date(+inspectionTime + 1), 168)).toBe("good");
  expect(await verify(leaf, root, new Date("2026-01-04T00:00:00Z"), 168)).toBe("stale");
});

async function localList(count: number, extensions: Extension[]) {
  const keys = await ecKeys();
  const ca = await issue(2, "Issuer", keys, "Issuer", keys);
  const keyIdentifier = new OctetString({ valueHex: new Uint8Array(20).fill(3) });
  ca.extensions!.push(new Extension({ extnID: "2.5.29.14", extnValue: keyIdentifier.toBER(false) }));
  await ca.sign(keys.privateKey, "SHA-256");
  const issuer = new Certificate({ schema: fromBER(ca.toSchema().toBER(false)).result });
  const start = new Time({ value: new Date("2026-01-01T00:00:00Z") });
  const list = new CertificateRevocationList({
    issuer: issuer.subject, version: 1, thisUpdate: start,
    nextUpdate: new Time({ value: new Date("2026-01-04T00:00:00Z") }),
    crlExtensions: new Extensions({ extensions: [
      new Extension({ extnID: "2.5.29.20", extnValue: new Integer({ value: 1 }).toBER(false) }),
      new Extension({ extnID: "2.5.29.35", extnValue: new AuthorityKeyIdentifier({ keyIdentifier }).toSchema().toBER(false) }),
    ] }),
    revokedCertificates: Array.from({ length: count }, (_, i) => new RevokedCertificate({
      userCertificate: new Integer({ value: i === count - 1 ? 11599 : 20000 + i }),
      revocationDate: start, crlEntryExtensions: new Extensions({ extensions }),
    })),
  });
  await list.sign(keys.privateKey, "SHA-256");
  return { issuer, bytes: new Uint8Array(list.toSchema(true).toBER(false)) };
}

const reason = (code: number, critical = false) => new Extension({
  extnID: "2.5.29.21", critical, extnValue: Uint8Array.of(10, 1, code).buffer,
});

test("a large local list detects the last revoked serial beyond the Adobe scan limit", async () => {
  const { issuer, bytes } = await localList(8507, [reason(4)]);
  expect(bytes.length).toBeGreaterThan(256 * 1024);
  const readers = prepareIssuerCrls([bytes]);
  if (readers === "limit-exceeded") throw new Error(readers);
  expect(await readers[0]!(listed, issuer, inspectionTime)).toBe("revoked");
  expect(await readArchiveCrl(bytes, 2)!(leaf, issuer, inspectionTime)).toBe("unsupported");
}, 30000);

test.each([
  [reason(8)], [reason(7)], [reason(4, true)], [reason(1), reason(1)],
].map(extensions => ({ extensions })))("unsupported CRL entry cannot prove absence ($#)", async ({ extensions }) => {
  const { issuer, bytes } = await localList(1, extensions);
  expect(await readArchiveCrl(bytes)!(leaf, issuer, inspectionTime)).toBe("unsupported");
});

test("reason and invalidity date entries preserve revocation", async () => {
  const date = new Extension({ extnID: "2.5.29.24", extnValue: Uint8Array.from(
    Buffer.from("180f32303235313031353138333030305a", "hex")).buffer });
  const { issuer, bytes } = await localList(1, [reason(1), date]);
  expect(await readArchiveCrl(bytes)!(listed, issuer, inspectionTime)).toBe("revoked");
});
