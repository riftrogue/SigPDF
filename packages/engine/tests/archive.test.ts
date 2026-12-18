import { Constructed, fromBER, Integer, Sequence } from "asn1js";
import { Attribute, CertificateRevocationList, ContentInfo, RevokedCertificate, SignedData, Time } from "pkijs";
import { beforeAll, expect, test } from "vitest";
import { adobeArchive, decodeCms, exactAttributes } from "../src/cms/archive";
import { verifyIntegrity } from "../src/cms/integrity";
import { checkRevocation } from "../src/revocation/check";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

const prefix = "/Contents ";
const gap = 128 * 1024;
const suffix = " synthetic tail";
const range: [0, number, number, number] = [0, prefix.length, prefix.length + gap + 2, suffix.length];
let bytes: Buffer;
let contents: Buffer;
let serial: number;

beforeAll(async () => {
  const key = await ecKeys();
  const issuer = await ecKeys();
  const cert = await issue(1, "Synthetic", key, "Issuer", issuer, false);
  const now = new Time({ value: new Date("2026-01-01T00:00:00Z") });
  const crl = new CertificateRevocationList({
    version: 1, issuer: cert.issuer, thisUpdate: now,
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
