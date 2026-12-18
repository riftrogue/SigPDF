import type { LocalAnchor } from "../trust/store.ts";
import { Constructed, Sequence, fromBER, ObjectIdentifier, OctetString } from "asn1js";
import {
  Certificate, ContentInfo, IssuerAndSerialNumber, SignedData, SignedDataVerifyError,
  type SignerInfo,
} from "pkijs";
import { buildChain, type EmbeddedCertificate } from "../certificates/chain.ts";
import { inspectCertificate } from "../certificates/inspect.ts";
import type { Candidate } from "../pdf/signatures.ts";
import type { IntegrityResult } from "../types.ts";

const dataOid = "1.2.840.113549.1.7.1";
const rsa = "1.2.840.113549.1.1.1";
const sha256 = "2.16.840.1.101.3.4.2.1";

function supportedAttributes(signer: SignerInfo): boolean {
  if (!signer.signedAttrs) return true;
  const attributes = signer.signedAttrs.attributes;
  function single(oid: string): unknown {
    const matches = attributes.filter(a => a.type === oid);
    if (matches.length === 1 && matches[0]?.values.length === 1) return matches[0].values[0];
    return undefined;
  }
  const type = single("1.2.840.113549.1.9.3");
  const digest = single("1.2.840.113549.1.9.4");
  return type instanceof ObjectIdentifier && type.valueBlock.toString() === dataOid &&
    digest instanceof OctetString && !digest.idBlock.isConstructed &&
    digest.valueBlock.valueHexView.byteLength === 32;
}

// PKI.js preserves CertificateSet order. Retain the original encoded bytes for fingerprints.
function embeddedCertificates(info: ContentInfo, cms: SignedData): EmbeddedCertificate[] {
  const set = info.content instanceof Sequence ? info.content.valueBlock.value[3] : undefined;
  if (!(set instanceof Constructed) || set.idBlock.tagClass !== 3 || set.idBlock.tagNumber !== 0) {
    return [];
  }
  const entries: EmbeddedCertificate[] = [];
  for (const [index, cert] of (cms.certificates ?? []).entries()) {
    const node = set.valueBlock.value[index];
    if (cert instanceof Certificate && node instanceof Sequence) {
      entries.push({ cert, bytes: node.valueBeforeDecodeView });
    }
  }
  return entries;
}

/** Check signed spans and assemble an embedded candidate path without deciding trust. */
export async function verifyIntegrity(
  bytes: Uint8Array, item: Candidate, anchors: readonly LocalAnchor[] = [],
): Promise<IntegrityResult> {
  const unknown: IntegrityResult = {
    integrity: "indeterminate", chain: { status: "not-built", certificates: [] },
  };
  const unsupported = { ...unknown, integrity: "unsupported" } as const;
  if (item.status !== "extracted" || item.subFilter !== "adbe.pkcs7.detached") return unsupported;
  const [first, start, end, length] = item.byteRange;
  if (!item.byteRange.every(Number.isSafeInteger) || first !== 0 || start <= 0 ||
      end <= start || length <= 0 || end > bytes.length - length) return unknown;

  try {
    // Decode one CMS object. Only zero-filled reservation space may follow it.
    const decoded = fromBER(item.contents, { maxDepth: 32, maxNodes: 4096 });
    if (decoded.offset <= 0 || item.contents.subarray(decoded.offset).some(b => b !== 0)) return unknown;
    const info = new ContentInfo({ schema: decoded.result });
    if (info.contentType !== "1.2.840.113549.1.7.2") return unsupported;
    const cms = new SignedData({ schema: info.content });
    // PKI.js otherwise prefers embedded content over the supplied PDF bytes.
    if (cms.encapContentInfo.eContent !== undefined ||
        cms.encapContentInfo.eContentType !== dataOid || cms.signerInfos.length !== 1) return unsupported;
    const signer = cms.signerInfos[0]!;
    const sid = signer.sid;
    if (!(sid instanceof IssuerAndSerialNumber) ||
        signer.digestAlgorithm.algorithmId !== sha256 ||
        !cms.digestAlgorithms.some(a => a.algorithmId === sha256) ||
        ![rsa, "1.2.840.113549.1.1.11"].includes(signer.signatureAlgorithm.algorithmId) ||
        !supportedAttributes(signer)) return unsupported;

    const embedded = embeddedCertificates(info, cms);
    const matches = embedded.filter(({ cert }) =>
      cert.issuer.isEqual(sid.issuer) && cert.serialNumber.isEqual(sid.serialNumber));
    if (matches.length !== 1) return unknown;
    const leaf = matches[0]!;
    if (leaf.cert.subjectPublicKeyInfo.algorithm.algorithmId !== rsa) return unsupported;
    const result: IntegrityResult = { ...unknown };
    result.signer = await inspectCertificate(leaf.cert, leaf.bytes.slice());
    const signed = new Uint8Array(start + length);
    signed.set(bytes.subarray(0, start));
    signed.set(bytes.subarray(end, end + length), start);
    try {
      const verified = await cms.verify({ signer: 0, data: signed.buffer, checkChain: false });
      result.integrity = verified === true ? "passed" : "failed";
    } catch (error) {
      // PKI.js 4 reports a signed message-digest mismatch as code 15.
      if (error instanceof SignedDataVerifyError && error.code === 15) result.integrity = "failed";
    }
    result.chain = await buildChain(leaf, result.signer, embedded, anchors);
    return result;
  } catch {
    return unknown;
  }
}
