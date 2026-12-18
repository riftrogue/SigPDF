import { digest as getDigest, signatureAlgorithm } from "../crypto/algorithms.ts";
import type { LocalAnchor } from "../trust/store.ts";
import { checkBinding } from "./binding.ts";
import { adobeArchive, decodeCms, exactAttributes } from "./archive.ts";
import {
  ContentInfo, IssuerAndSerialNumber, SignedData, SignedDataVerifyError,
} from "pkijs";
import { buildChain } from "../certificates/chain.ts";
import { inspectCertificate } from "../certificates/inspect.ts";
import type { Candidate } from "../pdf/signatures.ts";
import type { IntegrityResult } from "../types.ts";

import { dataOid, embeddedCertificates, exceedsCertificateLimit, supportedAttributes } from "./profile.ts";
import { inspectTimestamp, type TimestampContext } from "../timestamps/signature.ts";

/** Check signed spans and assemble an embedded candidate path without deciding trust. */
export async function verifyIntegrity(
  bytes: Uint8Array, item: Candidate, anchors: readonly LocalAnchor[] = [],
  timestampContext?: TimestampContext,
): Promise<IntegrityResult & { evidence?: NonNullable<SignedData["crls"]>; archiveCrls?: Uint8Array[] }> {
  const unknown: IntegrityResult = {
    timestamp: "unchecked", integrity: "indeterminate", chain: { status: "not-built", certificates: [] },
  };
  const unsupported = { ...unknown, integrity: "unsupported" } as const;
  if (item.status !== "extracted") return unsupported;
  const cades = item.subFilter === "ETSI.CAdES.detached";
  if (!cades && item.subFilter !== "adbe.pkcs7.detached") return unsupported;
  const [first, start, end, length] = item.byteRange;
  if (!item.byteRange.every(Number.isSafeInteger) || first !== 0 || start <= 0 ||
      end <= start || length <= 0 || end > bytes.length - length) return unknown;

  try {
    // Decode one CMS object. Only zero-filled reservation space may follow it.
    const { decoded, attrs, archiveCrls } = decodeCms(item.contents);
    if (decoded.offset <= 0) {
      // ASN1.js reports parser limits as strings. Unrecognized errors remain indeterminate.
      if (decoded.result.error === "Maximum ASN.1 node count exceeded") return { ...unknown, cmsLimit: "node-count" };
      if (decoded.result.error === "Maximum ASN.1 nesting depth exceeded") return { ...unknown, cmsLimit: "nesting-depth" };
      return unknown;
    }
    if (item.contents.subarray(decoded.offset).some(b => b !== 0)) return unknown;
    const info = new ContentInfo({ schema: decoded.result });
    if (info.contentType !== "1.2.840.113549.1.7.2") return unsupported;
    if (exceedsCertificateLimit(info)) return { ...unknown, cmsLimit: "certificate-count" };
    const cms = new SignedData({ schema: info.content });
    // PKI.js otherwise prefers embedded content over the supplied PDF bytes.
    if (cms.encapContentInfo.eContent !== undefined ||
        cms.encapContentInfo.eContentType !== dataOid || cms.signerInfos.length !== 1) return unsupported;
    const signer = cms.signerInfos[0]!;
    if (attrs && !exactAttributes(signer, attrs)) return unknown;
    if (signer.signedAttrs?.attributes.some(a => a.type === adobeArchive)) {
      unknown.adobeRevocation = "unchecked";
    }
    const sid = signer.sid;
    const hash = getDigest(signer.digestAlgorithm);
    if (!(sid instanceof IssuerAndSerialNumber) || !hash ||
        !cms.digestAlgorithms.some(a => getDigest(a) === hash) ||
        !supportedAttributes(signer, hash.size)) return unsupported;

    const embedded = embeddedCertificates(info, cms);
    const matches = embedded.filter(({ cert }) =>
      cert.issuer.isEqual(sid.issuer) && cert.serialNumber.isEqual(sid.serialNumber));
    if (matches.length !== 1) return unknown;
    const leaf = matches[0]!;
    const algorithm = signatureAlgorithm(signer.signatureAlgorithm, leaf.cert.subjectPublicKeyInfo.algorithm,
      signer.signature.valueBlock.valueHexView, signer.digestAlgorithm);
    if (!algorithm) return unsupported;
    const result: IntegrityResult = { ...unknown, algorithm };
    if (cades) {
      const binding = await checkBinding(signer, leaf);
      result.certificateBinding = binding;
      if (binding !== "matched") {
        result.integrity = binding === "mismatch" ? "failed" :
          binding === "indeterminate" ? "indeterminate" : "unsupported";
        return result;
      }
    }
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
    return { ...result, ...(result.integrity === "passed" && archiveCrls && { archiveCrls }),
      ...(cms.crls && { evidence: cms.crls }), ...await inspectTimestamp(signer, timestampContext) };
  } catch {
    return unknown;
  }
}
